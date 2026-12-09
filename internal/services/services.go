// Package services loads Nmap's nmap-services frequency table for top-port
// selection and port-to-service name resolution, with an embedded fallback list.
package services

import (
	"bufio"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Entry describes a port/protocol service definition.
type Entry struct {
	Name      string
	Port      uint16
	Protocol  string
	Frequency float64
}

// DB stores TCP/UDP port definitions ordered by Nmap open-frequency.
type DB struct {
	tcpByPort map[uint16]Entry
	udpByPort map[uint16]Entry
	tcpRanked []Entry
	udpRanked []Entry
}

var fallbackServices = []Entry{
	{Name: "http", Port: 80, Protocol: "tcp", Frequency: 0.90},
	{Name: "https", Port: 443, Protocol: "tcp", Frequency: 0.89},
	{Name: "ssh", Port: 22, Protocol: "tcp", Frequency: 0.85},
	{Name: "ftp", Port: 21, Protocol: "tcp", Frequency: 0.70},
	{Name: "telnet", Port: 23, Protocol: "tcp", Frequency: 0.65},
	{Name: "smtp", Port: 25, Protocol: "tcp", Frequency: 0.64},
	{Name: "domain", Port: 53, Protocol: "tcp", Frequency: 0.63},
	{Name: "pop3", Port: 110, Protocol: "tcp", Frequency: 0.55},
	{Name: "rpcbind", Port: 111, Protocol: "tcp", Frequency: 0.54},
	{Name: "msrpc", Port: 135, Protocol: "tcp", Frequency: 0.53},
	{Name: "netbios-ssn", Port: 139, Protocol: "tcp", Frequency: 0.52},
	{Name: "imap", Port: 143, Protocol: "tcp", Frequency: 0.51},
	{Name: "ldap", Port: 389, Protocol: "tcp", Frequency: 0.49},
	{Name: "microsoft-ds", Port: 445, Protocol: "tcp", Frequency: 0.48},
	{Name: "smtps", Port: 465, Protocol: "tcp", Frequency: 0.45},
	{Name: "submission", Port: 587, Protocol: "tcp", Frequency: 0.44},
	{Name: "ldaps", Port: 636, Protocol: "tcp", Frequency: 0.42},
	{Name: "imaps", Port: 993, Protocol: "tcp", Frequency: 0.41},
	{Name: "pop3s", Port: 995, Protocol: "tcp", Frequency: 0.40},
	{Name: "ms-sql-s", Port: 1433, Protocol: "tcp", Frequency: 0.39},
	{Name: "oracle", Port: 1521, Protocol: "tcp", Frequency: 0.36},
	{Name: "nfs", Port: 2049, Protocol: "tcp", Frequency: 0.35},
	{Name: "mysql", Port: 3306, Protocol: "tcp", Frequency: 0.38},
	{Name: "ms-wbt-server", Port: 3389, Protocol: "tcp", Frequency: 0.37},
	{Name: "postgresql", Port: 5432, Protocol: "tcp", Frequency: 0.34},
	{Name: "vnc", Port: 5900, Protocol: "tcp", Frequency: 0.33},
	{Name: "winrm", Port: 5985, Protocol: "tcp", Frequency: 0.32},
	{Name: "winrms", Port: 5986, Protocol: "tcp", Frequency: 0.31},
	{Name: "redis", Port: 6379, Protocol: "tcp", Frequency: 0.30},
	{Name: "http-alt", Port: 8000, Protocol: "tcp", Frequency: 0.29},
	{Name: "http-proxy", Port: 8080, Protocol: "tcp", Frequency: 0.58},
	{Name: "https-alt", Port: 8443, Protocol: "tcp", Frequency: 0.56},
	{Name: "http-alt", Port: 8888, Protocol: "tcp", Frequency: 0.27},
	{Name: "prometheus", Port: 9090, Protocol: "tcp", Frequency: 0.26},
	{Name: "elasticsearch", Port: 9200, Protocol: "tcp", Frequency: 0.25},
	{Name: "mongodb", Port: 27017, Protocol: "tcp", Frequency: 0.24},
	{Name: "domain", Port: 53, Protocol: "udp", Frequency: 0.80},
	{Name: "ntp", Port: 123, Protocol: "udp", Frequency: 0.70},
	{Name: "snmp", Port: 161, Protocol: "udp", Frequency: 0.65},
}

// Load parses Nmap's nmap-services file at path, falling back to an embedded
// common-services list when the file cannot be read.
func Load(path string) *DB {
	db := &DB{
		tcpByPort: make(map[uint16]Entry),
		udpByPort: make(map[uint16]Entry),
	}

	if path != "" {
		if f, err := os.Open(path); err == nil {
			defer f.Close()
			parseServicesReader(bufio.NewScanner(f), db)
		}
	}

	if len(db.tcpByPort) == 0 {
		for _, e := range fallbackServices {
			db.add(e)
		}
	}
	db.finalize()
	return db
}

func parseServicesReader(scanner *bufio.Scanner, db *DB) {
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Strip trailing inline comment before splitting fields.
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		portProto := strings.SplitN(fields[1], "/", 2)
		if len(portProto) != 2 {
			continue
		}
		pNum, err := strconv.Atoi(portProto[0])
		if err != nil || pNum < 1 || pNum > 65535 {
			continue
		}
		freq, err := strconv.ParseFloat(fields[2], 64)
		if err != nil {
			freq = 0
		}
		proto := strings.ToLower(portProto[1])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		db.add(Entry{
			Name:      name,
			Port:      uint16(pNum),
			Protocol:  proto,
			Frequency: freq,
		})
	}
}

func (d *DB) add(e Entry) {
	switch e.Protocol {
	case "tcp":
		if existing, ok := d.tcpByPort[e.Port]; !ok || e.Frequency > existing.Frequency {
			d.tcpByPort[e.Port] = e
		}
	case "udp":
		if existing, ok := d.udpByPort[e.Port]; !ok || e.Frequency > existing.Frequency {
			d.udpByPort[e.Port] = e
		}
	}
}

func (d *DB) finalize() {
	d.tcpRanked = make([]Entry, 0, len(d.tcpByPort))
	for _, e := range d.tcpByPort {
		d.tcpRanked = append(d.tcpRanked, e)
	}
	sort.Slice(d.tcpRanked, func(i, j int) bool {
		if d.tcpRanked[i].Frequency != d.tcpRanked[j].Frequency {
			return d.tcpRanked[i].Frequency > d.tcpRanked[j].Frequency
		}
		return d.tcpRanked[i].Port < d.tcpRanked[j].Port
	})

	d.udpRanked = make([]Entry, 0, len(d.udpByPort))
	for _, e := range d.udpByPort {
		d.udpRanked = append(d.udpRanked, e)
	}
	sort.Slice(d.udpRanked, func(i, j int) bool {
		if d.udpRanked[i].Frequency != d.udpRanked[j].Frequency {
			return d.udpRanked[i].Frequency > d.udpRanked[j].Frequency
		}
		return d.udpRanked[i].Port < d.udpRanked[j].Port
	})
}

// Count returns total loaded TCP+UDP entries.
func (d *DB) Count() int {
	if d == nil {
		return 0
	}
	return len(d.tcpByPort) + len(d.udpByPort)
}

// Lookup returns the service name for a port and protocol, or "unknown".
func (d *DB) Lookup(port uint16, proto string) string {
	if d == nil {
		return "unknown"
	}
	switch strings.ToLower(proto) {
	case "udp":
		if e, ok := d.udpByPort[port]; ok && e.Name != "" {
			return e.Name
		}
	default:
		if e, ok := d.tcpByPort[port]; ok && e.Name != "" {
			return e.Name
		}
	}
	return "unknown"
}

// TopTCP returns up to n most common TCP port numbers sorted ascending.
func (d *DB) TopTCP(n int) []uint16 {
	if d == nil || n <= 0 {
		return nil
	}
	limit := min(n, len(d.tcpRanked))
	out := make([]uint16, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, d.tcpRanked[i].Port)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
