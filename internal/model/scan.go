// Package model defines the unified data structures for scans, hosts,
// ports, TLS/HTTP enrichment metadata, and scan history diffs.
package model

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

var ansiEscapeRe = regexp.MustCompile(`\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)

// SchemaVersion identifies the JSON snapshot schema version.
const SchemaVersion = "1.0"

// ScanResult represents a complete normalized network scan snapshot.
type ScanResult struct {
	SchemaVersion string      `json:"schema_version"`
	ID            string      `json:"id"`
	CreatedAt     time.Time   `json:"created_at"`
	FinishedAt    time.Time   `json:"finished_at"`
	DurationSec   float64     `json:"duration_sec"`
	Mode          string      `json:"mode"`
	Profile       string      `json:"profile"`
	Command       string      `json:"command,omitempty"`
	NmapVersion   string      `json:"nmap_version,omitempty"`
	Targets       []string    `json:"targets"`
	Excludes      []string    `json:"excludes,omitempty"`
	Summary       ScanSummary `json:"summary"`
	Hosts         []Host      `json:"hosts"`
	Warnings      []string    `json:"warnings,omitempty"`
}

// ScanSummary aggregates key counts across a scan snapshot.
type ScanSummary struct {
	HostsTotal    int `json:"hosts_total"`
	HostsUp       int `json:"hosts_up"`
	HostsDown     int `json:"hosts_down"`
	OpenPorts     int `json:"open_ports"`
	FilteredPorts int `json:"filtered_ports"`
	ServicesCount int `json:"services_count"`
	TLSCount      int `json:"tls_count"`
	TLSIssues     int `json:"tls_issues"`
	HTTPCount     int `json:"http_count"`
}

// Host represents a discovered network host and its services and probes.
type Host struct {
	IP            string         `json:"ip"`
	MAC           string         `json:"mac,omitempty"`
	Vendor        string         `json:"vendor,omitempty"`
	Hostnames     []Hostname     `json:"hostnames,omitempty"`
	Status        string         `json:"status"`
	StatusReason  string         `json:"status_reason,omitempty"`
	OS            string         `json:"os,omitempty"`
	OSAccuracy    int            `json:"os_accuracy,omitempty"`
	OSMatches     []OSMatch      `json:"os_matches,omitempty"`
	Distance      int            `json:"distance,omitempty"`
	UptimeSeconds int64          `json:"uptime_seconds,omitempty"`
	Ports         []Port         `json:"ports,omitempty"`
	HostScripts   []ScriptResult `json:"host_scripts,omitempty"`
	TLS           []TLSInfo      `json:"tls,omitempty"`
	HTTP          []HTTPInfo     `json:"http,omitempty"`
}

// Hostname stores a resolved DNS or user-specified hostname.
type Hostname struct {
	Name string `json:"name"`
	Type string `json:"type,omitempty"`
}

// OSMatch holds an Nmap OS fingerprint match.
type OSMatch struct {
	Name     string   `json:"name"`
	Accuracy int      `json:"accuracy"`
	Family   string   `json:"family,omitempty"`
	Vendor   string   `json:"vendor,omitempty"`
	CPEs     []string `json:"cpes,omitempty"`
}

// Port describes a scanned TCP/UDP/SCTP port and detected service metadata.
type Port struct {
	Number     uint16         `json:"port"`
	Protocol   string         `json:"protocol"`
	State      string         `json:"state"`
	Reason     string         `json:"reason,omitempty"`
	Service    string         `json:"service,omitempty"`
	Product    string         `json:"product,omitempty"`
	Version    string         `json:"version,omitempty"`
	ExtraInfo  string         `json:"extra_info,omitempty"`
	Tunnel     string         `json:"tunnel,omitempty"`
	Method     string         `json:"method,omitempty"`
	Confidence int            `json:"confidence,omitempty"`
	Banner     string         `json:"banner,omitempty"`
	CPEs       []string       `json:"cpes,omitempty"`
	Scripts    []ScriptResult `json:"scripts,omitempty"`
}

// ScriptResult stores output from an Nmap NSE script.
type ScriptResult struct {
	ID     string `json:"id"`
	Output string `json:"output"`
}

// TLSInfo captures certificate and cipher details for a TLS-enabled port.
type TLSInfo struct {
	Port              uint16    `json:"port"`
	Protocol          string    `json:"protocol"`
	ServerName        string    `json:"server_name,omitempty"`
	Version           string    `json:"version,omitempty"`
	CipherSuite       string    `json:"cipher_suite,omitempty"`
	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	SANs              []string  `json:"sans,omitempty"`
	NotBefore         time.Time `json:"not_before,omitempty"`
	NotAfter          time.Time `json:"not_after,omitempty"`
	DaysRemaining     int       `json:"days_remaining"`
	IsSelfSigned      bool      `json:"is_self_signed"`
	IsExpired         bool      `json:"is_expired"`
	FingerprintSHA256 string    `json:"fingerprint_sha256,omitempty"`
	Issues            []string  `json:"issues,omitempty"`
	Error             string    `json:"error,omitempty"`
}

// HTTPInfo captures HTTP service headers, status, and security header posture.
type HTTPInfo struct {
	Port                   uint16   `json:"port"`
	Scheme                 string   `json:"scheme"`
	URL                    string   `json:"url"`
	StatusCode             int      `json:"status_code"`
	Title                  string   `json:"title,omitempty"`
	Server                 string   `json:"server,omitempty"`
	PoweredBy              string   `json:"powered_by,omitempty"`
	RedirectURL            string   `json:"redirect_url,omitempty"`
	ContentType            string   `json:"content_type,omitempty"`
	SecurityHeaders        []string `json:"security_headers,omitempty"`
	MissingSecurityHeaders []string `json:"missing_security_headers,omitempty"`
	Error                  string   `json:"error,omitempty"`
}

// ScanDiff captures differences between a baseline and current scan snapshot.
type ScanDiff struct {
	BaselineID    string      `json:"baseline_id"`
	CurrentID     string      `json:"current_id"`
	BaselineTime  time.Time   `json:"baseline_time"`
	CurrentTime   time.Time   `json:"current_time"`
	Targets       []string    `json:"targets,omitempty"`
	Summary       DiffSummary `json:"summary"`
	AddedHosts    []Host      `json:"added_hosts,omitempty"`
	RemovedHosts  []Host      `json:"removed_hosts,omitempty"`
	ModifiedHosts []HostDiff  `json:"modified_hosts,omitempty"`
}

// DiffSummary aggregates counts of changes detected between two scans.
type DiffSummary struct {
	AddedHosts      int `json:"added_hosts"`
	RemovedHosts    int `json:"removed_hosts"`
	ModifiedHosts   int `json:"modified_hosts"`
	NewOpenPorts    int `json:"new_open_ports"`
	ClosedPorts     int `json:"closed_ports"`
	ChangedServices int `json:"changed_services"`
	TLSChanges      int `json:"tls_changes"`
}

// HostDiff captures port, OS, and TLS changes for a host present in both scans.
type HostDiff struct {
	IP           string     `json:"ip"`
	Hostnames    []string   `json:"hostnames,omitempty"`
	AddedPorts   []Port     `json:"added_ports,omitempty"`
	RemovedPorts []Port     `json:"removed_ports,omitempty"`
	ChangedPorts []PortDiff `json:"changed_ports,omitempty"`
	OSChanged    bool       `json:"os_changed,omitempty"`
	OldOS        string     `json:"old_os,omitempty"`
	NewOS        string     `json:"new_os,omitempty"`
	TLSChanged   bool       `json:"tls_changed,omitempty"`
	TLSNotes     []string   `json:"tls_notes,omitempty"`
}

// PortDiff describes a state or service change on a specific port.
type PortDiff struct {
	Port       uint16 `json:"port"`
	Protocol   string `json:"protocol"`
	OldState   string `json:"old_state"`
	NewState   string `json:"new_state"`
	OldService string `json:"old_service,omitempty"`
	NewService string `json:"new_service,omitempty"`
	OldProduct string `json:"old_product,omitempty"`
	NewProduct string `json:"new_product,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
}

// Normalize sorts hosts, ports, TLS, and HTTP entries deterministically and
// recomputes summary totals.
func (s *ScanResult) Normalize() {
	if s.SchemaVersion == "" {
		s.SchemaVersion = SchemaVersion
	}
	for i := range s.Hosts {
		sortPorts(s.Hosts[i].Ports)
		sort.Slice(s.Hosts[i].TLS, func(a, b int) bool {
			return s.Hosts[i].TLS[a].Port < s.Hosts[i].TLS[b].Port
		})
		sort.Slice(s.Hosts[i].HTTP, func(a, b int) bool {
			if s.Hosts[i].HTTP[a].Port != s.Hosts[i].HTTP[b].Port {
				return s.Hosts[i].HTTP[a].Port < s.Hosts[i].HTTP[b].Port
			}
			return s.Hosts[i].HTTP[a].Scheme < s.Hosts[i].HTTP[b].Scheme
		})
	}
	sort.Slice(s.Hosts, func(i, j int) bool {
		ai, errI := netip.ParseAddr(s.Hosts[i].IP)
		aj, errJ := netip.ParseAddr(s.Hosts[j].IP)
		if errI == nil && errJ == nil {
			return ai.Compare(aj) < 0
		}
		return s.Hosts[i].IP < s.Hosts[j].IP
	})
	s.ComputeSummary()
}

// ComputeSummary updates Summary counters from the Hosts slice.
func (s *ScanResult) ComputeSummary() {
	var sum ScanSummary
	sum.HostsTotal = len(s.Hosts)
	svcSet := make(map[string]struct{})
	for _, h := range s.Hosts {
		switch h.Status {
		case "up":
			sum.HostsUp++
		case "down":
			sum.HostsDown++
		}
		for _, p := range h.Ports {
			switch p.State {
			case "open":
				sum.OpenPorts++
				if p.Service != "" && p.Service != "unknown" {
					svcSet[p.Service] = struct{}{}
				}
			case "filtered", "open|filtered":
				sum.FilteredPorts++
			}
		}
		for _, t := range h.TLS {
			if t.Error == "" {
				sum.TLSCount++
				sum.TLSIssues += len(t.Issues)
			}
		}
		for _, hp := range h.HTTP {
			if hp.Error == "" {
				sum.HTTPCount++
			}
		}
	}
	if sum.HostsTotal > 0 && sum.HostsUp == 0 && sum.HostsDown == 0 {
		sum.HostsUp = sum.HostsTotal
	}
	sum.ServicesCount = len(svcSet)
	s.Summary = sum
}

func sortPorts(ports []Port) {
	sort.Slice(ports, func(i, j int) bool {
		if ports[i].Number != ports[j].Number {
			return ports[i].Number < ports[j].Number
		}
		return ports[i].Protocol < ports[j].Protocol
	})
}

// SanitizeText strips ANSI escape sequences and non-printable control characters
// while optionally preserving spaces/newlines.
func SanitizeText(s string, singleLine bool) string {
	if s == "" {
		return ""
	}
	cleaned := ansiEscapeRe.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			if singleLine {
				b.WriteByte(' ')
			} else if r == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	if singleLine {
		return strings.Join(strings.Fields(b.String()), " ")
	}
	return strings.TrimSpace(b.String())
}
