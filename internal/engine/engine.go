// Package engine orchestrates hybrid, Nmap, and Go high-concurrency scans
// along with OUI vendor lookup, TLS/HTTP inspection, and result normalization.
package engine

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/tejassroot/netscope/internal/config"
	"github.com/tejassroot/netscope/internal/fastscan"
	"github.com/tejassroot/netscope/internal/history"
	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/nmap"
	"github.com/tejassroot/netscope/internal/oui"
	"github.com/tejassroot/netscope/internal/probe"
	"github.com/tejassroot/netscope/internal/services"
	"github.com/tejassroot/netscope/internal/target"
)

// ScanRequest configures an execution across hybrid, nmap, or fast engines.
type ScanRequest struct {
	Targets      []string
	Excludes     []string
	Mode         string
	Profile      string
	PortSpec     string
	TopPorts     int
	Concurrency  int
	RateLimit    int
	ProbeTimeout time.Duration
	UDP          bool
	OSDetection  bool
	Scripts      string
	Timing       string
	Interface    string
	MaxHosts     int
	NoTLS        bool
	NoHTTP       bool
	NoDNS        bool
	SkipPing     bool
	OpenOnly     bool
	Verbose      bool
	Logf         func(format string, args ...any)
}

// Engine holds loaded service and OUI databases and Nmap capability info.
type Engine struct {
	NmapBin  string
	NmapCaps nmap.Capabilities
	SvcDB    *services.DB
	OUIDB    *oui.DB
}

// New initializes an Engine using standard system Nmap paths.
func New() *Engine {
	return &Engine{
		NmapBin:  config.DefaultNmapBinary,
		NmapCaps: nmap.DetectCapabilities(config.DefaultNmapBinary),
		SvcDB:    services.Load(config.DefaultNmapServices),
		OUIDB:    oui.Load(config.DefaultNmapMACPrefixes),
	}
}

// Run executes the configured scan pipeline and returns a normalized ScanResult.
func (e *Engine) Run(ctx context.Context, req ScanRequest) (*model.ScanResult, error) {
	started := time.Now().UTC()
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "hybrid"
	}
	profile := strings.ToLower(strings.TrimSpace(req.Profile))
	if profile == "" {
		profile = "standard"
	}

	maxHosts := req.MaxHosts
	if maxHosts <= 0 {
		maxHosts = config.DefaultMaxExpandHosts
	}
	spec, err := target.ParseTargets(req.Targets, req.Excludes, maxHosts)
	if err != nil {
		return nil, err
	}

	ports, portRangeStr, topN, err := e.resolvePorts(profile, req.PortSpec, req.TopPorts)
	if err != nil {
		return nil, err
	}

	res := &model.ScanResult{
		SchemaVersion: model.SchemaVersion,
		ID:            history.GenerateID(spec.Raw, started),
		CreatedAt:     started,
		Mode:          mode,
		Profile:       profile,
		Targets:       spec.Raw,
		Excludes:      spec.Excludes,
		NmapVersion:   e.NmapCaps.Version,
	}

	if mode != "fast" && !e.NmapCaps.Available {
		res.Warnings = append(res.Warnings, "nmap binary not found in PATH; falling back to pure-Go fast scanner")
		mode = "fast"
		res.Mode = "fast"
	}

	switch mode {
	case "nmap":
		if err := e.runNmapMode(ctx, req, spec, portRangeStr, topN, res); err != nil {
			return nil, err
		}
	case "fast":
		e.runFastMode(ctx, req, spec, ports, res)
	case "hybrid":
		if err := e.runHybridMode(ctx, req, spec, ports, portRangeStr, topN, res); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unknown scan mode %q (valid: hybrid, nmap, fast)", req.Mode)
	}

	if profile != "discovery" && (!req.NoTLS || !req.NoHTTP) {
		e.log(req, "Running TLS/HTTP enrichment probes across discovered open ports...")
		probe.EnrichHosts(ctx, res.Hosts, probe.Options{
			Concurrency: min(max(req.Concurrency, 16), 128),
			Timeout:     maxDuration(req.ProbeTimeout, 2500*time.Millisecond),
			ProbeTLS:    !req.NoTLS,
			ProbeHTTP:   !req.NoHTTP,
		})
	}

	res.FinishedAt = time.Now().UTC()
	res.DurationSec = res.FinishedAt.Sub(started).Seconds()
	res.Normalize()
	return res, nil
}

// EnrichImported enriches an imported Nmap XML ScanResult with OUI lookup and
// optional live TLS/HTTP probes.
func (e *Engine) EnrichImported(ctx context.Context, res *model.ScanResult, runProbes bool, concurrency int, timeout time.Duration) {
	if res == nil {
		return
	}
	for i := range res.Hosts {
		if res.Hosts[i].MAC != "" && res.Hosts[i].Vendor == "" {
			res.Hosts[i].Vendor = e.OUIDB.Lookup(res.Hosts[i].MAC)
		}
	}
	if runProbes {
		probe.EnrichHosts(ctx, res.Hosts, probe.Options{
			Concurrency: concurrency,
			Timeout:     timeout,
			ProbeTLS:    true,
			ProbeHTTP:   true,
		})
	}
	res.Normalize()
}

func (e *Engine) runNmapMode(
	ctx context.Context,
	req ScanRequest,
	spec *target.Spec,
	portRangeStr string,
	topN int,
	res *model.ScanResult,
) error {
	nmapOpts := buildNmapOptions(req, spec.NmapArgs, res.Profile, portRangeStr, topN, req.SkipPing)
	e.log(req, "Running Nmap (%s profile) against %s...", res.Profile, strings.Join(spec.NmapArgs, ", "))
	nres, warnings, err := nmap.Run(ctx, e.NmapBin, nmapOpts, e.OUIDB)
	res.Warnings = append(res.Warnings, warnings...)
	if err != nil {
		return err
	}
	res.Command = nres.Command
	res.NmapVersion = nres.NmapVersion
	res.Hosts = nres.Hosts

	// Enrich any local LAN MACs from /proc/net/arp if Nmap didn't populate them.
	fastscan.EnrichHostsMetadata(ctx, res.Hosts, fastscan.Options{
		NoDNS:        true,
		ARPTablePath: config.DefaultARPTablePath,
	}, e.OUIDB)
	return nil
}

func (e *Engine) runFastMode(
	ctx context.Context,
	req ScanRequest,
	spec *target.Spec,
	ports []uint16,
	res *model.ScanResult,
) {
	fopts := fastscan.Options{
		Concurrency:  req.Concurrency,
		ProbeTimeout: req.ProbeTimeout,
		RateLimit:    req.RateLimit,
		GrabBanners:  true,
		NoDNS:        req.NoDNS,
		ARPTablePath: config.DefaultARPTablePath,
	}
	if res.Profile == "discovery" {
		e.log(req, "Running pure-Go LAN/host discovery...")
		hosts, warns := fastscan.DiscoverHosts(ctx, spec, fopts, e.OUIDB)
		res.Hosts = hosts
		res.Warnings = append(res.Warnings, warns...)
		return
	}

	e.log(req, "Running Go high-concurrency sweep (%d ports, concurrency=%d)...", len(ports), max(req.Concurrency, config.DefaultConcurrency))
	hosts, warns := fastscan.ScanPorts(ctx, spec, ports, fopts, e.SvcDB, e.OUIDB)
	res.Hosts = hosts
	res.Warnings = append(res.Warnings, warns...)
	if req.UDP {
		res.Warnings = append(res.Warnings, "UDP scanning is not available in fast mode; use --mode hybrid or --mode nmap as root")
	}
}

func (e *Engine) runHybridMode(
	ctx context.Context,
	req ScanRequest,
	spec *target.Spec,
	ports []uint16,
	portRangeStr string,
	topN int,
	res *model.ScanResult,
) error {
	if res.Profile == "discovery" {
		if err := e.runNmapMode(ctx, req, spec, "", 0, res); err != nil {
			return err
		}
		return nil
	}

	// Phase 1: High-concurrency Go TCP sweep to locate live hosts and open ports quickly.
	fopts := fastscan.Options{
		Concurrency:  req.Concurrency,
		ProbeTimeout: req.ProbeTimeout,
		RateLimit:    req.RateLimit,
		GrabBanners:  true,
		NoDNS:        req.NoDNS,
		ARPTablePath: config.DefaultARPTablePath,
	}
	e.log(req, "Phase 1/2: Go fast sweep (%d ports across targets)...", len(ports))
	fastHosts, warns := fastscan.ScanPorts(ctx, spec, ports, fopts, e.SvcDB, e.OUIDB)
	res.Warnings = append(res.Warnings, warns...)

	var liveIPs []string
	openPortSet := make(map[uint16]struct{})
	fastMap := make(map[string]model.Host, len(fastHosts))
	for _, h := range fastHosts {
		fastMap[h.IP] = h
		hasOpen := false
		for _, p := range h.Ports {
			if p.State == "open" {
				openPortSet[p.Number] = struct{}{}
				hasOpen = true
			}
		}
		if hasOpen || h.Status == "up" {
			liveIPs = append(liveIPs, h.IP)
		}
	}

	// If no open TCP ports found and no UDP requested, return discovered live hosts (if any).
	if len(openPortSet) == 0 && !(req.UDP && e.NmapCaps.IsRoot) {
		res.Hosts = fastHosts
		if req.UDP && !e.NmapCaps.IsRoot {
			res.Warnings = append(res.Warnings, "UDP scanning (-sU) requires root privileges; skipping UDP probes")
		}
		return nil
	}

	// Phase 2: Targeted Nmap deep fingerprinting on only live IPs and discovered open ports.
	nmapTargets := liveIPs
	if len(nmapTargets) == 0 {
		nmapTargets = spec.NmapArgs
	}
	var openPortsSlice []uint16
	for p := range openPortSet {
		openPortsSlice = append(openPortsSlice, p)
	}
	targetedPorts := target.FormatPortRanges(openPortsSlice)
	if targetedPorts == "" {
		targetedPorts = portRangeStr
	}

	nmapOpts := buildNmapOptions(req, nmapTargets, res.Profile, targetedPorts, topN, true)

	e.log(req, "Phase 2/2: Nmap fingerprinting (%d live hosts, ports=%s)...", len(nmapTargets), targetedPorts)
	nres, nwarns, err := nmap.Run(ctx, e.NmapBin, nmapOpts, e.OUIDB)
	res.Warnings = append(res.Warnings, nwarns...)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		// Graceful degradation to Go fast-sweep results if Nmap fails unexpectedly.
		res.Warnings = append(res.Warnings, fmt.Sprintf("nmap stage failed (%v); returning fast-sweep findings", err))
		res.Hosts = fastHosts
		return nil
	}

	res.Command = nres.Command
	res.NmapVersion = nres.NmapVersion
	res.Hosts = mergeHybridHosts(fastMap, nres.Hosts)
	fastscan.EnrichHostsMetadata(ctx, res.Hosts, fastscan.Options{
		NoDNS:        req.NoDNS,
		ARPTablePath: config.DefaultARPTablePath,
	}, e.OUIDB)
	return nil
}

func mergeHybridHosts(fastMap map[string]model.Host, nmapHosts []model.Host) []model.Host {
	merged := make([]model.Host, 0, max(len(fastMap), len(nmapHosts)))
	seen := make(map[string]struct{}, len(nmapHosts))

	for _, nh := range nmapHosts {
		seen[nh.IP] = struct{}{}
		if fh, ok := fastMap[nh.IP]; ok {
			if nh.MAC == "" {
				nh.MAC = fh.MAC
			}
			if nh.Vendor == "" {
				nh.Vendor = fh.Vendor
			}
			nh.Hostnames = mergeHostnames(nh.Hostnames, fh.Hostnames)

			fastPortMap := make(map[string]model.Port, len(fh.Ports))
			for _, fp := range fh.Ports {
				fastPortMap[fmt.Sprintf("%d/%s", fp.Number, fp.Protocol)] = fp
			}
			for pi := range nh.Ports {
				key := fmt.Sprintf("%d/%s", nh.Ports[pi].Number, nh.Ports[pi].Protocol)
				if fp, found := fastPortMap[key]; found {
					if nh.Ports[pi].Banner == "" {
						nh.Ports[pi].Banner = fp.Banner
					}
					if nh.Ports[pi].Tunnel == "" && fp.Tunnel != "" {
						nh.Ports[pi].Tunnel = fp.Tunnel
					}
					if (nh.Ports[pi].Service == "" || nh.Ports[pi].Service == "unknown") && fp.Service != "" {
						nh.Ports[pi].Service = fp.Service
					}
				}
			}
		}
		merged = append(merged, nh)
	}

	for ip, fh := range fastMap {
		if _, ok := seen[ip]; !ok {
			merged = append(merged, fh)
		}
	}
	return merged
}

func mergeHostnames(a, b []model.Hostname) []model.Hostname {
	out := make([]model.Hostname, 0, len(a)+len(b))
	seen := make(map[string]struct{})
	for _, hn := range append(append([]model.Hostname(nil), a...), b...) {
		if hn.Name == "" {
			continue
		}
		if _, ok := seen[hn.Name]; !ok {
			seen[hn.Name] = struct{}{}
			out = append(out, hn)
		}
	}
	return out
}

func (e *Engine) resolvePorts(profile, portSpec string, topPorts int) ([]uint16, string, int, error) {
	if profile == "discovery" {
		return nil, "", 0, nil
	}
	if portSpec != "" {
		ports, rangeStr, err := target.ParsePortSpec(portSpec, e.SvcDB)
		return ports, rangeStr, 0, err
	}
	if topPorts > 0 {
		ports := e.SvcDB.TopTCP(topPorts)
		return ports, "", topPorts, nil
	}
	switch profile {
	case "quick":
		return e.SvcDB.TopTCP(100), "", 100, nil
	case "standard", "deep":
		return e.SvcDB.TopTCP(1000), "", 1000, nil
	case "full":
		ports, rangeStr, err := target.ParsePortSpec("1-65535", e.SvcDB)
		return ports, rangeStr, 0, err
	default:
		return nil, "", 0, fmt.Errorf("unknown scan profile %q (valid: discovery, quick, standard, deep, full)", profile)
	}
}

func (e *Engine) log(req ScanRequest, format string, args ...any) {
	if req.Verbose && req.Logf != nil {
		req.Logf(format, args...)
	}
}

func buildNmapOptions(
	req ScanRequest,
	targets []string,
	profile, portSpec string,
	topPorts int,
	skipPing bool,
) nmap.Options {
	return nmap.Options{
		Targets:     targets,
		Excludes:    req.Excludes,
		Profile:     profile,
		PortSpec:    portSpec,
		TopPorts:    topPorts,
		UDP:         req.UDP,
		OSDetection: req.OSDetection,
		Scripts:     req.Scripts,
		Timing:      req.Timing,
		Interface:   req.Interface,
		MinRate:     req.RateLimit,
		NoDNS:       req.NoDNS,
		SkipPing:    skipPing,
		OpenOnly:    req.OpenOnly,
	}
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
