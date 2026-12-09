package oui

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadAndLookupMAC(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "mac-prefixes")
	data := "# comment\nAABBCC Custom Vendor Corp\n005056 VMware\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	db := Load(p)
	if got := db.Lookup("aa:bb:cc:11:22:33"); got != "Custom Vendor Corp" {
		t.Fatalf("unexpected vendor for colon MAC: %q", got)
	}
	if got := db.Lookup("0050.56dd.eeff"); got != "VMware" {
		t.Fatalf("unexpected vendor for dot MAC: %q", got)
	}
	if got := FormatMAC("aa-bb-cc-dd-ee-ff"); got != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("unexpected FormatMAC output: %q", got)
	}
}

func TestReadARPTable(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "arp")
	arpData := `IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         52:54:00:12:34:56     *        eth0
192.168.1.2      0x1         0x0         00:00:00:00:00:00     *        eth0
`
	if err := os.WriteFile(p, []byte(arpData), 0o600); err != nil {
		t.Fatal(err)
	}

	table := ReadARPTable(p)
	if len(table) != 1 {
		t.Fatalf("expected 1 valid ARP entry, got %d", len(table))
	}
	entry, ok := table[netip.MustParseAddr("192.168.1.1")]
	if !ok || entry.MAC != "52:54:00:12:34:56" || entry.Device != "eth0" {
		t.Fatalf("unexpected ARP entry: %+v", entry)
	}
}
