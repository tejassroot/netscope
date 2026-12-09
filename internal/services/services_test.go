package services

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServicesAndTopTCP(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "nmap-services")
	data := `# header
ssh	22/tcp	0.95	# Secure Shell
http	80/tcp	0.99	# HTTP
https	443/tcp	0.90
domain	53/udp	0.88
`
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}

	db := Load(p)
	if db.Lookup(22, "tcp") != "ssh" {
		t.Fatalf("expected ssh, got %q", db.Lookup(22, "tcp"))
	}
	if db.Lookup(53, "udp") != "domain" {
		t.Fatalf("expected domain/udp, got %q", db.Lookup(53, "udp"))
	}
	top2 := db.TopTCP(2)
	if len(top2) != 2 || top2[0] != 22 || top2[1] != 80 {
		t.Fatalf("unexpected top2 TCP ports: %v", top2)
	}
}
