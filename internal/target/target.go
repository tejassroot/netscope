// Package target validates and expands IP addresses, CIDRs, IP ranges,
// hostnames, target files, exclude lists, and port specifications.
package target

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/tejassroot/netscope/internal/services"
)

var validHostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,253}[A-Za-z0-9])?$`)

// Spec contains normalized targets and exclusions for scanning.
type Spec struct {
	Raw          []string
	Excludes     []string
	NmapExcludes []string
	IPs          []netip.Addr
	Hostnames    []string
	NmapArgs     []string
}

type ipRange struct {
	start netip.Addr
	end   netip.Addr
}

type excludeMatcher struct {
	prefixes     []netip.Prefix
	ranges       []ipRange
	hosts        map[string]struct{}
	nmapExcludes []string
}

// LoadTargetFile reads non-empty, non-comment target lines from a file.
func LoadTargetFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open target file: %w", err)
	}
	defer f.Close()

	var targets []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			if strings.HasPrefix(tok, "#") {
				break
			}
			targets = append(targets, tok)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read target file: %w", err)
	}
	return targets, nil
}

// ParseTargets validates raw target specs, applies exclusions, and expands IPs up to maxExpand.
func ParseTargets(raw []string, excludes []string, maxExpand int) (*Spec, error) {
	if len(raw) == 0 {
		return nil, errors.New("at least one target is required")
	}
	if maxExpand <= 0 {
		maxExpand = 65536
	}

	ex, err := buildExcludeMatcher(excludes)
	if err != nil {
		return nil, err
	}

	spec := &Spec{
		Raw:          append([]string(nil), raw...),
		Excludes:     append([]string(nil), excludes...),
		NmapExcludes: ex.nmapExcludes,
	}
	seenIP := make(map[netip.Addr]struct{})
	seenHost := make(map[string]struct{})

	for _, item := range raw {
		tok := strings.TrimSpace(item)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			return nil, fmt.Errorf("invalid target %q: targets must not start with '-'", tok)
		}

		if err := parseOneTarget(tok, ex, maxExpand, spec, seenIP, seenHost); err != nil {
			return nil, err
		}
	}

	if len(spec.IPs) == 0 && len(spec.Hostnames) == 0 {
		return nil, errors.New("no scannable targets remain after applying exclusions")
	}

	sort.Slice(spec.IPs, func(i, j int) bool {
		return spec.IPs[i].Compare(spec.IPs[j]) < 0
	})
	sort.Strings(spec.Hostnames)
	return spec, nil
}

func parseOneTarget(
	tok string,
	ex *excludeMatcher,
	maxExpand int,
	spec *Spec,
	seenIP map[netip.Addr]struct{},
	seenHost map[string]struct{},
) error {
	if addr, err := netip.ParseAddr(tok); err == nil {
		addr = addr.Unmap()
		spec.NmapArgs = append(spec.NmapArgs, addr.String())
		if !ex.matchesIP(addr) {
			if _, ok := seenIP[addr]; !ok {
				seenIP[addr] = struct{}{}
				spec.IPs = append(spec.IPs, addr)
			}
		}
		return nil
	}

	if prefix, err := netip.ParsePrefix(tok); err == nil {
		prefix = prefix.Masked()
		count := prefixHostEstimate(prefix)
		if count > uint64(maxExpand) {
			return fmt.Errorf("target CIDR %q expands to >%d hosts (limit %d)", tok, count, maxExpand)
		}
		spec.NmapArgs = append(spec.NmapArgs, prefix.String())
		for addr := prefix.Addr(); prefix.Contains(addr); addr = addr.Next() {
			if !ex.matchesIP(addr) {
				if _, ok := seenIP[addr]; !ok {
					seenIP[addr] = struct{}{}
					spec.IPs = append(spec.IPs, addr)
				}
			}
			if !addr.Next().IsValid() {
				break
			}
		}
		return nil
	}

	if r, ok, err := parseIPv4Range(tok); ok {
		if err != nil {
			return err
		}
		count := rangeCount(r)
		if count > uint64(maxExpand) {
			return fmt.Errorf("target range %q expands to %d hosts (limit %d)", tok, count, maxExpand)
		}
		spec.NmapArgs = append(spec.NmapArgs, formatRangeForNmap(r)...)
		for addr := r.start; addr.Compare(r.end) <= 0; addr = addr.Next() {
			if !ex.matchesIP(addr) {
				if _, ok := seenIP[addr]; !ok {
					seenIP[addr] = struct{}{}
					spec.IPs = append(spec.IPs, addr)
				}
			}
			if addr == r.end {
				break
			}
		}
		return nil
	}

	if !validHostnameRe.MatchString(tok) {
		return fmt.Errorf("invalid target specification %q", tok)
	}
	lower := strings.ToLower(tok)
	spec.NmapArgs = append(spec.NmapArgs, lower)
	if !ex.matchesHost(lower) {
		if _, ok := seenHost[lower]; !ok {
			seenHost[lower] = struct{}{}
			spec.Hostnames = append(spec.Hostnames, lower)
		}
	}
	return nil
}

func buildExcludeMatcher(excludes []string) (*excludeMatcher, error) {
	ex := &excludeMatcher{
		hosts: make(map[string]struct{}),
	}
	for _, raw := range excludes {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			if strings.HasPrefix(tok, "-") {
				return nil, fmt.Errorf("invalid exclude %q", tok)
			}
			if addr, err := netip.ParseAddr(tok); err == nil {
				addr = addr.Unmap()
				ex.prefixes = append(ex.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
				ex.nmapExcludes = append(ex.nmapExcludes, addr.String())
				continue
			}
			if prefix, err := netip.ParsePrefix(tok); err == nil {
				masked := prefix.Masked()
				ex.prefixes = append(ex.prefixes, masked)
				ex.nmapExcludes = append(ex.nmapExcludes, masked.String())
				continue
			}
			if r, ok, err := parseIPv4Range(tok); ok {
				if err != nil {
					return nil, err
				}
				ex.ranges = append(ex.ranges, r)
				ex.nmapExcludes = append(ex.nmapExcludes, formatRangeForNmap(r)...)
				continue
			}
			if !validHostnameRe.MatchString(tok) {
				return nil, fmt.Errorf("invalid exclude %q", tok)
			}
			lower := strings.ToLower(tok)
			ex.hosts[lower] = struct{}{}
			ex.nmapExcludes = append(ex.nmapExcludes, lower)
		}
	}
	return ex, nil
}

func (e *excludeMatcher) matchesIP(addr netip.Addr) bool {
	if e == nil {
		return false
	}
	for _, p := range e.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	for _, r := range e.ranges {
		if addr.Compare(r.start) >= 0 && addr.Compare(r.end) <= 0 {
			return true
		}
	}
	return false
}

func (e *excludeMatcher) matchesHost(host string) bool {
	if e == nil {
		return false
	}
	_, ok := e.hosts[strings.ToLower(host)]
	return ok
}

// parseIPv4Range parses "192.168.1.1-50" or "192.168.1.1-192.168.1.50".
func parseIPv4Range(s string) (ipRange, bool, error) {
	idx := strings.IndexByte(s, '-')
	if idx <= 0 {
		return ipRange{}, false, nil
	}
	left := s[:idx]
	right := s[idx+1:]
	start, err := netip.ParseAddr(left)
	if err != nil || !start.Is4() {
		return ipRange{}, false, nil
	}

	var end netip.Addr
	if lastOctet, err := strconv.Atoi(right); err == nil {
		if lastOctet < 0 || lastOctet > 255 {
			return ipRange{}, true, fmt.Errorf("invalid IPv4 range end octet in %q", s)
		}
		b := start.As4()
		b[3] = byte(lastOctet)
		end = netip.AddrFrom4(b)
	} else {
		parsedEnd, err := netip.ParseAddr(right)
		if err != nil || !parsedEnd.Is4() {
			return ipRange{}, true, fmt.Errorf("invalid IPv4 range %q", s)
		}
		end = parsedEnd
	}
	if start.Compare(end) > 0 {
		return ipRange{}, true, fmt.Errorf("invalid IPv4 range %q: start > end", s)
	}
	return ipRange{start: start, end: end}, true, nil
}

func prefixHostEstimate(p netip.Prefix) uint64 {
	hostBits := p.Addr().BitLen() - p.Bits()
	if hostBits >= 63 {
		return ^uint64(0)
	}
	return uint64(1) << hostBits
}

func rangeCount(r ipRange) uint64 {
	s := r.start.As4()
	e := r.end.As4()
	sv := uint32(s[0])<<24 | uint32(s[1])<<16 | uint32(s[2])<<8 | uint32(s[3])
	ev := uint32(e[0])<<24 | uint32(e[1])<<16 | uint32(e[2])<<8 | uint32(e[3])
	return uint64(ev-sv) + 1
}

// formatRangeForNmap splits an IPv4 range into Nmap-compatible octet ranges
// (e.g. "192.168.1.10-20") along /24 boundaries, because Nmap does not support
// "IP1-IP2" syntax.
func formatRangeForNmap(r ipRange) []string {
	s := r.start.As4()
	e := r.end.As4()
	startSlash24 := uint32(s[0])<<16 | uint32(s[1])<<8 | uint32(s[2])
	endSlash24 := uint32(e[0])<<16 | uint32(e[1])<<8 | uint32(e[2])

	var out []string
	for cur := startSlash24; cur <= endSlash24; cur++ {
		lo := byte(0)
		hi := byte(255)
		if cur == startSlash24 {
			lo = s[3]
		}
		if cur == endSlash24 {
			hi = e[3]
		}
		a := byte(cur >> 16)
		b := byte(cur >> 8)
		c := byte(cur)
		if lo == hi {
			out = append(out, fmt.Sprintf("%d.%d.%d.%d", a, b, c, lo))
		} else {
			out = append(out, fmt.Sprintf("%d.%d.%d.%d-%d", a, b, c, lo, hi))
		}
	}
	return out
}

// ParsePortSpec parses port specs ("22,80,443", "1-1024", "top100", "top1000", "all")
// into a sorted deduplicated port slice and an Nmap-compatible -p argument string.
func ParsePortSpec(spec string, svcDB *services.DB) ([]uint16, string, error) {
	s := strings.TrimSpace(strings.ToLower(spec))
	if s == "" {
		return nil, "", errors.New("empty port specification")
	}

	if strings.HasPrefix(s, "top") {
		nStr := strings.TrimPrefix(s, "top")
		n, err := strconv.Atoi(nStr)
		if err != nil || n <= 0 || n > 65535 {
			return nil, "", fmt.Errorf("invalid top-ports spec %q", spec)
		}
		ports := svcDB.TopTCP(n)
		return ports, FormatPortRanges(ports), nil
	}

	if s == "all" || s == "-" {
		ports := make([]uint16, 65535)
		for i := 1; i <= 65535; i++ {
			ports[i-1] = uint16(i)
		}
		return ports, "1-65535", nil
	}

	seen := make(map[uint16]struct{})
	var ports []uint16
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return nil, "", fmt.Errorf("invalid port range %q", part)
			}
			lo, err1 := strconv.Atoi(strings.TrimSpace(bounds[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, "", fmt.Errorf("invalid port range %q", part)
			}
			for p := lo; p <= hi; p++ {
				u := uint16(p)
				if _, ok := seen[u]; !ok {
					seen[u] = struct{}{}
					ports = append(ports, u)
				}
			}
			continue
		}

		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, "", fmt.Errorf("invalid port %q", part)
		}
		u := uint16(p)
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			ports = append(ports, u)
		}
	}

	if len(ports) == 0 {
		return nil, "", errors.New("no valid ports specified")
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })
	return ports, FormatPortRanges(ports), nil
}

// FormatPortRanges compresses sorted port numbers into compact Nmap range syntax.
func FormatPortRanges(ports []uint16) string {
	if len(ports) == 0 {
		return ""
	}
	sorted := append([]uint16(nil), ports...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	var parts []string
	start := sorted[0]
	prev := sorted[0]
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == prev {
			continue
		}
		if sorted[i] == prev+1 {
			prev = sorted[i]
			continue
		}
		parts = append(parts, formatRangePair(start, prev))
		start = sorted[i]
		prev = sorted[i]
	}
	parts = append(parts, formatRangePair(start, prev))
	return strings.Join(parts, ",")
}

func formatRangePair(start, end uint16) string {
	if start == end {
		return strconv.Itoa(int(start))
	}
	return fmt.Sprintf("%d-%d", start, end)
}
