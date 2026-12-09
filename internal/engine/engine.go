// Package engine orchestrates hybrid, Nmap, and Go high-concurrency scans
// along with OUI vendor lookup, TLS/HTTP inspection, and result normalization.
package engine

import (
	"context"
	"fmt"
	"net/netip"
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
	Progress     bool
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

	if req.Concurrency > config.MaxConcurrency {
		res.Warnings = append(res.Warnings, fmt.Sprintf("concurrency %d clamped to max %d", req.Concurrency, config.MaxConcurrency))
		req.Concurrency = config.MaxConcurrency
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

	if profile != "discovery" && len(res.Hosts) > 0 && (!req.NoTLS || !req.NoHTTP) {
		e.progress(req, "Inspecting TLS certificates & HTTP metadata...")
		probe.EnrichHosts(ctx, res.Hosts, probe.Options{
			Concurrency: min(max(req.Concurrency, 16), 128),
			Timeout:     maxDuration(req.ProbeTimeout, 2000*time.Millisecond),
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
	nmapOpts := buildNmapOptions(req, spec.NmapArgs, spec.NmapExcludes, res.Profile, portRangeStr, topN, req.SkipPing)
	e.progress(req, "Running Nmap (%s profile) against %d target spec(s)...", res.Profile, len(spec.NmapArgs))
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
		e.progress(req, "Discovering live hosts across %d IP(s)...", len(spec.IPs)+len(spec.Hostnames))
		hosts, warns := fastscan.DiscoverHosts(ctx, spec, fopts, e.OUIDB)
		res.Hosts = hosts
		res.Warnings = append(res.Warnings, warns...)
		return
	}

	sweepSpec := spec
	var discoveredMap map[string]model.Host
	if !req.SkipPing && len(spec.IPs) > 8 {
		e.progress(req, "Discovering live hosts across %d IP(s)...", len(spec.IPs)+len(spec.Hostnames))
		discOpts := fopts
		discOpts.ProbeTimeout = minDuration(maxDuration(fopts.ProbeTimeout, 400*time.Millisecond), 500*time.Millisecond)
		discHosts, discWarns := fastscan.DiscoverHosts(ctx, spec, discOpts, e.OUIDB)
		res.Warnings = append(res.Warnings, discWarns...)
		if len(discHosts) == 0 {
			res.Hosts = nil
			return
		}
		sweepSpec, discoveredMap = buildLiveSpec(discHosts, spec)
	}

	e.progress(req, "Sweeping %d TCP ports across %d host(s)...", len(ports), len(sweepSpec.IPs)+len(sweepSpec.Hostnames))
	hosts, warns := fastscan.ScanPorts(ctx, sweepSpec, ports, fopts, e.SvcDB, e.OUIDB)
	res.Hosts = mergeDiscoveredMetadata(discoveredMap, hosts)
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
		return e.runNmapMode(ctx, req, spec, "", 0, res)
	}

	sweepSpec := spec
	var discoveredMap map[string]model.Host

	// Phase 1 (subnets/multi-host): Fast ARP/ICMP/TCP host discovery with Nmap -sn
	// avoids probing thousands of dead IPs on subnets like /24.
	if !req.SkipPing && len(spec.IPs)+len(spec.Hostnames) > 4 {
		e.progress(req, "[1/3] Discovering live hosts across %d target(s)...", len(spec.IPs)+len(spec.Hostnames))
		discOpts := buildNmapOptions(req, spec.NmapArgs, spec.NmapExcludes, "discovery", "", 0, false)
		dres, dwarns, err := nmap.Run(ctx, e.NmapBin, discOpts, e.OUIDB)
		res.Warnings = append(res.Warnings, dwarns...)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			res.Warnings = append(res.Warnings, fmt.Sprintf("host discovery failed (%v); sweeping all targets", err))
		} else {
			if dres.NmapVersion != "" {
				res.NmapVersion = dres.NmapVersion
			}
			var liveDisc []model.Host
			for _, h := range dres.Hosts {
				if h.Status != "down" {
					liveDisc = append(liveDisc, h)
				}
			}
			if len(liveDisc) == 0 {
				return nil
			}
			sweepSpec, discoveredMap = buildLiveSpec(liveDisc, spec)
		}
	}

	// Phase 2: High-concurrency Go TCP sweep across live hosts only.
	fopts := fastscan.Options{
		Concurrency:  req.Concurrency,
		ProbeTimeout: req.ProbeTimeout,
		RateLimit:    req.RateLimit,
		GrabBanners:  true,
		NoDNS:        req.NoDNS,
		ARPTablePath: config.DefaultARPTablePath,
	}
	e.progress(req, "[2/3] Fast-sweeping %d port(s) across %d live host(s)...", len(ports), len(sweepSpec.IPs)+len(sweepSpec.Hostnames))
	fastHosts, warns := fastscan.ScanPorts(ctx, sweepSpec, ports, fopts, e.SvcDB, e.OUIDB)
	res.Warnings = append(res.Warnings, warns...)
	fastHosts = mergeDiscoveredMetadata(discoveredMap, fastHosts)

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

	// If no open TCP ports found and no UDP requested, return discovered live hosts.
	if len(openPortSet) == 0 && !(req.UDP && e.NmapCaps.IsRoot) {
		res.Hosts = fastHosts
		if req.UDP && !e.NmapCaps.IsRoot {
			res.Warnings = append(res.Warnings, "UDP scanning (-sU) requires root privileges; skipping UDP probes")
		}
		return nil
	}

	// Phase 3: Targeted Nmap fingerprinting on only live IPs and discovered open ports.
	nmapTargets := liveIPs
	if len(nmapTargets) == 0 {
		nmapTargets = sweepSpec.NmapArgs
	}
	var openPortsSlice []uint16
	for p := range openPortSet {
		openPortsSlice = append(openPortsSlice, p)
	}
	targetedPorts := target.FormatPortRanges(openPortsSlice)
	if targetedPorts == "" {
		targetedPorts = portRangeStr
	}

	nmapOpts := buildNmapOptions(req, nmapTargets, spec.NmapExcludes, res.Profile, targetedPorts, topN, true)

	e.progress(req, "[3/3] Fingerprinting %d live host(s) on port(s) %s with Nmap...", len(nmapTargets), targetedPorts)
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

func buildLiveSpec(discHosts []model.Host, orig *target.Spec) (*target.Spec, map[string]model.Host) {
	liveSpec := &target.Spec{
		Raw:      orig.Raw,
		Excludes: orig.Excludes,
	}
	discMap := make(map[string]model.Host, len(discHosts))
	seen := make(map[netip.Addr]struct{}, len(discHosts))

	for _, h := range discHosts {
		if h.IP == "" {
			continue
		}
		discMap[h.IP] = h
		if addr, err := netip.ParseAddr(h.IP); err == nil {
			addr = addr.Unmap()
			if _, ok := seen[addr]; !ok {
				seen[addr] = struct{}{}
				liveSpec.IPs = append(liveSpec.IPs, addr)
				liveSpec.NmapArgs = append(liveSpec.NmapArgs, addr.String())
			}
		}
	}
	return liveSpec, discMap
}

func mergeDiscoveredMetadata(discMap map[string]model.Host, scanned []model.Host) []model.Host {
	if len(discMap) == 0 {
		return scanned
	}
	out := make([]model.Host, 0, max(len(discMap), len(scanned)))
	seen := make(map[string]struct{}, len(scanned))

	for _, h := range scanned {
		seen[h.IP] = struct{}{}
		if dh, ok := discMap[h.IP]; ok {
			if h.MAC == "" {
				h.MAC = dh.MAC
			}
			if h.Vendor == "" {
				h.Vendor = dh.Vendor
			}
			h.Hostnames = mergeHostnames(h.Hostnames, dh.Hostnames)
		}
		out = append(out, h)
	}
	for ip, dh := range discMap {
		if _, ok := seen[ip]; !ok {
			out = append(out, dh)
		}
	}
	return out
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

func buildNmapOptions(
	req ScanRequest,
	targets []string,
	excludes []string,
	profile, portSpec string,
	topPorts int,
	skipPing bool,
) nmap.Options {
	return nmap.Options{
		Targets:     targets,
		Excludes:    excludes,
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

func (e *Engine) progress(req ScanRequest, format string, args ...any) {
	if (req.Progress || req.Verbose) && req.Logf != nil {
		req.Logf(format, args...)
	}
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
