// Package fastscan implements a high-concurrency Go TCP port scanner,
// host discovery engine, lightweight banner grabber, and local ARP/DNS enricher.
package fastscan

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tejassroot/netscope/internal/config"
	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/oui"
	"github.com/tejassroot/netscope/internal/services"
	"github.com/tejassroot/netscope/internal/target"
)

// Options controls Go concurrent sweep behavior.
type Options struct {
	Concurrency  int
	ProbeTimeout time.Duration
	RateLimit    int
	GrabBanners  bool
	NoDNS        bool
	ARPTablePath string
}

type portJob struct {
	ip   string
	port uint16
}

type portHit struct {
	ip   string
	port model.Port
}

var (
	sshBannerRe    = regexp.MustCompile(`^SSH-[0-9.]+-([A-Za-z0-9._-]+)(?:\s+(.*))?$`)
	serverHeaderRe = regexp.MustCompile(`(?im)^Server:\s*([^\r\n]+)`)
)

// DiscoveryProbePorts are checked during pure-Go host discovery sweeps.
var DiscoveryProbePorts = []uint16{22, 53, 80, 443, 445, 3389, 8080, 8443}

// ResolveTargets converts parsed target IPs and hostnames into deduplicated IP
// strings mapped to any user-supplied hostnames.
func ResolveTargets(ctx context.Context, spec *target.Spec) ([]string, map[string][]model.Hostname, []string) {
	hostMap := make(map[string][]model.Hostname)
	seen := make(map[string]struct{})
	var ips []string
	var warnings []string

	for _, addr := range spec.IPs {
		s := addr.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			ips = append(ips, s)
		}
	}

	resolver := &net.Resolver{}
	for _, hn := range spec.Hostnames {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := resolver.LookupHost(lctx, hn)
		cancel()
		if err != nil || len(addrs) == 0 {
			warnings = append(warnings, fmt.Sprintf("could not resolve hostname %q: %v", hn, err))
			continue
		}
		for _, a := range addrs {
			parsed, err := netip.ParseAddr(a)
			if err != nil {
				continue
			}
			s := parsed.Unmap().String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				ips = append(ips, s)
			}
			hostMap[s] = append(hostMap[s], model.Hostname{Name: hn, Type: "user"})
		}
	}
	return ips, hostMap, warnings
}

// DiscoverHosts checks which target IPs are alive via local ARP cache and
// concurrent TCP liveness probes, enriching MAC/Vendor and PTR hostnames.
func DiscoverHosts(
	ctx context.Context,
	spec *target.Spec,
	opts Options,
	ouiDB *oui.DB,
) ([]model.Host, []string) {
	opts = normalizeOpts(opts)
	ips, userHosts, warnings := ResolveTargets(ctx, spec)
	arpTable := oui.ReadARPTable(opts.ARPTablePath)

	liveSet := make(map[string]string) // ip -> reason
	var mu sync.Mutex

	// Any target already present in the local ARP cache is live on L2.
	for _, ipStr := range ips {
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			if _, ok := arpTable[addr]; ok {
				liveSet[ipStr] = "arp-cache"
			}
		}
	}

	// Probe common TCP ports across targets not yet proven live.
	var probeTargets []string
	for _, ipStr := range ips {
		if _, ok := liveSet[ipStr]; !ok {
			probeTargets = append(probeTargets, ipStr)
		}
	}

	jobs := make(chan portJob, min(opts.Concurrency*2, 4096))
	var wg sync.WaitGroup
	workers := min(opts.Concurrency, len(probeTargets)*len(DiscoveryProbePorts))
	if workers < 1 && len(probeTargets) > 0 {
		workers = 1
	}

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				mu.Lock()
				_, already := liveSet[job.ip]
				mu.Unlock()
				if already {
					continue
				}
				if probeReachable(ctx, job.ip, job.port, opts.ProbeTimeout) {
					mu.Lock()
					if _, exists := liveSet[job.ip]; !exists {
						liveSet[job.ip] = fmt.Sprintf("tcp-probe-%d", job.port)
					}
					mu.Unlock()
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		for _, ipStr := range probeTargets {
			for _, p := range DiscoveryProbePorts {
				select {
				case <-ctx.Done():
					return
				case jobs <- portJob{ip: ipStr, port: p}:
				}
			}
		}
	}()
	wg.Wait()

	hosts := make([]model.Host, 0, len(liveSet))
	for ipStr, reason := range liveSet {
		h := model.Host{
			IP:           ipStr,
			Status:       "up",
			StatusReason: reason,
			Hostnames:    append([]model.Hostname(nil), userHosts[ipStr]...),
		}
		hosts = append(hosts, h)
	}
	EnrichHostsMetadata(ctx, hosts, opts, ouiDB)
	return hosts, warnings
}

// ScanPorts performs high-concurrency TCP connect scanning and optional banner
// grabbing across all targets and ports.
func ScanPorts(
	ctx context.Context,
	spec *target.Spec,
	ports []uint16,
	opts Options,
	svcDB *services.DB,
	ouiDB *oui.DB,
) ([]model.Host, []string) {
	opts = normalizeOpts(opts)
	ips, userHosts, warnings := ResolveTargets(ctx, spec)
	if len(ips) == 0 || len(ports) == 0 {
		return nil, warnings
	}

	totalJobs := len(ips) * len(ports)
	workers := min(opts.Concurrency, totalJobs)
	if workers < 1 {
		workers = 1
	}

	jobs := make(chan portJob, min(workers*4, 8192))
	hits := make(chan portHit, min(workers*2, 4096))

	var limiter <-chan time.Time
	var ticker *time.Ticker
	if opts.RateLimit > 0 {
		interval := time.Second / time.Duration(opts.RateLimit)
		if interval < time.Microsecond {
			interval = time.Microsecond
		}
		ticker = time.NewTicker(interval)
		defer ticker.Stop()
		limiter = ticker.C
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				if ctx.Err() != nil {
					return
				}
				if limiter != nil {
					select {
					case <-ctx.Done():
						return
					case <-limiter:
					}
				}
				if p, open := scanTCPPort(ctx, job.ip, job.port, opts, svcDB); open {
					hits <- portHit{ip: job.ip, port: p}
				}
			}
		}()
	}

	go func() {
		defer close(jobs)
		// Interleave ports across IPs so we don't hammer a single host sequentially.
		for _, port := range ports {
			for _, ipStr := range ips {
				select {
				case <-ctx.Done():
					return
				case jobs <- portJob{ip: ipStr, port: port}:
				}
			}
		}
	}()

	go func() {
		wg.Wait()
		close(hits)
	}()

	hostPorts := make(map[string][]model.Port)
	for hit := range hits {
		hostPorts[hit.ip] = append(hostPorts[hit.ip], hit.port)
	}

	// Include hosts present in local ARP table even if 0 scanned ports were open.
	arpTable := oui.ReadARPTable(opts.ARPTablePath)
	for _, ipStr := range ips {
		if _, hasPorts := hostPorts[ipStr]; hasPorts {
			continue
		}
		if addr, err := netip.ParseAddr(ipStr); err == nil {
			if _, inARP := arpTable[addr]; inARP {
				hostPorts[ipStr] = nil
			}
		}
	}

	hosts := make([]model.Host, 0, len(hostPorts))
	for ipStr, openPorts := range hostPorts {
		reason := "syn-ack"
		if len(openPorts) == 0 {
			reason = "arp-cache"
		}
		hosts = append(hosts, model.Host{
			IP:           ipStr,
			Status:       "up",
			StatusReason: reason,
			Hostnames:    append([]model.Hostname(nil), userHosts[ipStr]...),
			Ports:        openPorts,
		})
	}

	EnrichHostsMetadata(ctx, hosts, opts, ouiDB)
	return hosts, warnings
}

// EnrichHostsMetadata populates MAC/Vendor from /proc/net/arp and resolves PTR
// hostnames concurrently when NoDNS is false.
func EnrichHostsMetadata(ctx context.Context, hosts []model.Host, opts Options, ouiDB *oui.DB) {
	opts = normalizeOpts(opts)
	arpTable := oui.ReadARPTable(opts.ARPTablePath)

	for i := range hosts {
		if hosts[i].MAC == "" {
			if addr, err := netip.ParseAddr(hosts[i].IP); err == nil {
				if entry, ok := arpTable[addr]; ok {
					hosts[i].MAC = entry.MAC
				}
			}
		}
		if hosts[i].MAC != "" && hosts[i].Vendor == "" && ouiDB != nil {
			hosts[i].Vendor = ouiDB.Lookup(hosts[i].MAC)
		}
	}

	if opts.NoDNS || len(hosts) == 0 {
		return
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, min(32, len(hosts)))
	resolver := &net.Resolver{}

	for i := range hosts {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			lctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
			names, err := resolver.LookupAddr(lctx, hosts[idx].IP)
			cancel()
			if err != nil || len(names) == 0 {
				return
			}
			existing := make(map[string]struct{}, len(hosts[idx].Hostnames))
			for _, hn := range hosts[idx].Hostnames {
				existing[strings.TrimSuffix(hn.Name, ".")] = struct{}{}
			}
			for _, n := range names {
				clean := strings.TrimSuffix(strings.TrimSpace(n), ".")
				if clean == "" {
					continue
				}
				if _, ok := existing[clean]; !ok {
					existing[clean] = struct{}{}
					hosts[idx].Hostnames = append(hosts[idx].Hostnames, model.Hostname{
						Name: clean,
						Type: "PTR",
					})
				}
			}
		}(i)
	}
	wg.Wait()
}

func probeReachable(ctx context.Context, ip string, port uint16, timeout time.Duration) bool {
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		// Connection refused still proves host stack is alive on the network!
		return strings.Contains(strings.ToLower(err.Error()), "connection refused")
	}
	_ = conn.Close()
	return true
}

func scanTCPPort(
	ctx context.Context,
	ip string,
	port uint16,
	opts Options,
	svcDB *services.DB,
) (model.Port, bool) {
	dialer := net.Dialer{Timeout: opts.ProbeTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return model.Port{}, false
	}
	defer conn.Close()

	svcName := "unknown"
	if svcDB != nil {
		svcName = svcDB.Lookup(port, "tcp")
	}

	p := model.Port{
		Number:     port,
		Protocol:   "tcp",
		State:      "open",
		Reason:     "syn-ack",
		Service:    svcName,
		Method:     "table",
		Confidence: 3,
	}

	if opts.GrabBanners {
		grabBanner(conn, ip, &p, opts.ProbeTimeout)
	}
	return p, true
}

func grabBanner(conn net.Conn, ip string, p *model.Port, timeout time.Duration) {
	passiveWait := minDuration(timeout, 200*time.Millisecond)
	if isLikelyHTTPPort(p.Number, p.Service) {
		passiveWait = minDuration(timeout, 50*time.Millisecond)
	}
	_ = conn.SetReadDeadline(time.Now().Add(passiveWait))

	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if n == 0 && (err == nil || isTimeout(err)) && !isKnownNonHTTPPort(p.Number, p.Service) {
		_ = conn.SetWriteDeadline(time.Now().Add(350 * time.Millisecond))
		_, _ = io.WriteString(conn, fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: netscope\r\n\r\n", ip))
		_ = conn.SetReadDeadline(time.Now().Add(minDuration(timeout, 450*time.Millisecond)))
		n, _ = conn.Read(buf)
	}
	if n <= 0 {
		return
	}

	// TLS Alert record (content type 0x15, TLS major version 0x03) reveals a TLS listener.
	if n >= 2 && buf[0] == 0x15 && buf[1] == 0x03 {
		p.Tunnel = "ssl"
		if p.Service == "" || p.Service == "unknown" {
			p.Service = "https"
		}
		p.Method = "probed"
		p.Confidence = 7
		return
	}

	raw := sanitizeBanner(string(buf[:n]))
	if raw == "" {
		return
	}
	p.Banner = raw
	p.Method = "probed"
	p.Confidence = 7

	interpretBanner(raw, p)
}

func interpretBanner(banner string, p *model.Port) {
	firstLine := banner
	if idx := strings.IndexByte(banner, '\n'); idx >= 0 {
		firstLine = strings.TrimSpace(banner[:idx])
	}

	if m := sshBannerRe.FindStringSubmatch(firstLine); len(m) >= 2 {
		p.Service = "ssh"
		p.Product, p.Version = splitProductVersion(m[1])
		return
	}

	if strings.HasPrefix(firstLine, "HTTP/1.") || strings.HasPrefix(firstLine, "HTTP/2") {
		lower := strings.ToLower(banner)
		if strings.Contains(lower, "sent to https") || strings.Contains(lower, "http request was sent to https") {
			p.Service = "https"
			p.Tunnel = "ssl"
		} else if !strings.Contains(strings.ToLower(p.Service), "http") {
			p.Service = "http"
		}
		if sm := serverHeaderRe.FindStringSubmatch(banner); len(sm) >= 2 {
			srv := strings.TrimSpace(sm[1])
			p.Product, p.Version = splitProductVersion(srv)
		}
		return
	}

	if strings.HasPrefix(firstLine, "220 ") {
		lower := strings.ToLower(firstLine)
		switch {
		case strings.Contains(lower, "smtp") || strings.Contains(lower, "postfix") || strings.Contains(lower, "exim"):
			p.Service = "smtp"
		case strings.Contains(lower, "ftp") || strings.Contains(lower, "vsftpd") || strings.Contains(lower, "proftpd"):
			p.Service = "ftp"
		}
		p.ExtraInfo = strings.TrimPrefix(firstLine, "220 ")
		return
	}

	if strings.HasPrefix(firstLine, "+OK") && p.Number == 110 {
		p.Service = "pop3"
	} else if strings.HasPrefix(firstLine, "* OK") && p.Number == 143 {
		p.Service = "imap"
	} else if strings.Contains(firstLine, "RFB ") {
		p.Service = "vnc"
		p.Version = strings.TrimSpace(strings.TrimPrefix(firstLine, "RFB"))
	}
}

func splitProductVersion(s string) (string, string) {
	s = strings.TrimSpace(s)
	if idx := strings.IndexAny(s, "/_ "); idx > 0 {
		prod := strings.TrimSpace(s[:idx])
		rest := strings.TrimSpace(s[idx+1:])
		if sp := strings.IndexByte(rest, ' '); sp > 0 {
			rest = rest[:sp]
		}
		return prod, rest
	}
	return s, ""
}

func isLikelyHTTPPort(port uint16, svc string) bool {
	if strings.Contains(strings.ToLower(svc), "http") {
		return true
	}
	switch port {
	case 80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090:
		return true
	default:
		return false
	}
}

func isKnownNonHTTPPort(port uint16, svc string) bool {
	switch port {
	case 21, 22, 23, 25, 110, 135, 139, 143, 443, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8443, 9443, 27017:
		return true
	}
	lower := strings.ToLower(svc)
	return lower == "ssh" || lower == "ftp" || lower == "smtp" || lower == "mysql" || lower == "postgresql" || lower == "microsoft-ds"
}

func sanitizeBanner(s string) string {
	clean := model.SanitizeText(s, false)
	if clean == "" {
		return ""
	}
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(clean))
	lines := 0
	for sc.Scan() && lines < 6 {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			if lines > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(line)
			lines++
		}
	}
	out := b.String()
	if len(out) > 300 {
		return out[:297] + "..."
	}
	return out
}

func normalizeOpts(opts Options) Options {
	if opts.Concurrency <= 0 {
		opts.Concurrency = config.DefaultConcurrency
	} else if opts.Concurrency > config.MaxConcurrency {
		opts.Concurrency = config.MaxConcurrency
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = config.DefaultProbeTimeout
	}
	if opts.ARPTablePath == "" {
		opts.ARPTablePath = config.DefaultARPTablePath
	}
	return opts
}

func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
