// Package oui provides MAC address vendor OUI lookups backed by Nmap's
// nmap-mac-prefixes database, a compact fallback table, and /proc/net/arp parsing.
package oui

import (
	"bufio"
	"net/netip"
	"os"
	"strings"
)

// DB maps normalized 6-character uppercase MAC OUI prefixes to vendor names.
type DB struct {
	prefixes map[string]string
}

// ARPEntry represents a neighbor entry read from /proc/net/arp.
type ARPEntry struct {
	IP     netip.Addr
	MAC    string
	Device string
	Flags  string
}

var fallbackPrefixes = map[string]string{
	"000569": "VMware",
	"000C29": "VMware",
	"001C14": "VMware",
	"005056": "VMware",
	"00155D": "Microsoft Hyper-V",
	"080027": "Oracle VirtualBox",
	"0A0027": "Oracle VirtualBox",
	"525400": "QEMU/KVM",
	"B827EB": "Raspberry Pi Foundation",
	"DCA632": "Raspberry Pi Trading",
	"E45F01": "Raspberry Pi Trading",
	"00163E": "Xen",
	"0242AC": "Docker",
	"001B21": "Intel",
	"3C970E": "Wistron InfoComm",
	"F09FC2": "Ubiquiti",
	"788A20": "Ubiquiti",
	"00000C": "Cisco Systems",
}

// Load reads MAC prefix mappings from path, falling back to built-in prefixes
// if the file is unavailable.
func Load(path string) *DB {
	db := &DB{
		prefixes: make(map[string]string, len(fallbackPrefixes)),
	}
	for k, v := range fallbackPrefixes {
		db.prefixes[k] = v
	}
	if path == "" {
		return db
	}

	f, err := os.Open(path)
	if err != nil {
		return db
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) < 8 {
			continue
		}
		prefix := strings.ToUpper(line[:6])
		if !isHex6(prefix) {
			continue
		}
		vendor := strings.TrimSpace(line[6:])
		if vendor != "" {
			db.prefixes[prefix] = vendor
		}
	}
	return db
}

// Count returns the number of loaded OUI prefix entries.
func (d *DB) Count() int {
	if d == nil {
		return 0
	}
	return len(d.prefixes)
}

// Lookup resolves a MAC address (any common delimiter format) to a vendor name.
func (d *DB) Lookup(mac string) string {
	if d == nil || mac == "" {
		return ""
	}
	norm := normalizeMAC(mac)
	if len(norm) < 6 {
		return ""
	}
	return d.prefixes[norm[:6]]
}

// FormatMAC normalizes a MAC string into colon-separated uppercase hex.
func FormatMAC(mac string) string {
	hex := normalizeMAC(mac)
	if len(hex) != 12 {
		return strings.ToUpper(strings.TrimSpace(mac))
	}
	var b strings.Builder
	b.Grow(17)
	for i := 0; i < 12; i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(hex[i : i+2])
	}
	return b.String()
}

// ReadARPTable parses Linux /proc/net/arp and returns entries with valid non-zero MACs.
func ReadARPTable(path string) map[netip.Addr]ARPEntry {
	result := make(map[netip.Addr]ARPEntry)
	f, err := os.Open(path)
	if err != nil {
		return result
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if first {
			first = false
			continue
		}
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		addr, err := netip.ParseAddr(fields[0])
		if err != nil {
			continue
		}
		mac := FormatMAC(fields[3])
		if mac == "" || mac == "00:00:00:00:00:00" {
			continue
		}
		result[addr] = ARPEntry{
			IP:     addr,
			MAC:    mac,
			Flags:  fields[2],
			Device: fields[5],
		}
	}
	return result
}

func normalizeMAC(mac string) string {
	var b strings.Builder
	b.Grow(12)
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c - 'a' + 'A')
		case c >= 'A' && c <= 'F':
			b.WriteByte(c)
		}
	}
	return b.String()
}

func isHex6(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
