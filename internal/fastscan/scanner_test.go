package fastscan

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/tejassroot/netscope/internal/config"
	"github.com/tejassroot/netscope/internal/oui"
	"github.com/tejassroot/netscope/internal/services"
	"github.com/tejassroot/netscope/internal/target"
)

func TestScanPortsLocalBannerAndHTTP(t *testing.T) {
	// 1. Mock SSH banner TCP listener.
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshLn.Close()
	go func() {
		for {
			c, err := sshLn.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_9.6p1 Debian-4\r\n")
			_ = c.Close()
		}
	}()
	sshPort := uint16(sshLn.Addr().(*net.TCPAddr).Port)

	// 2. Mock HTTP server.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "NetscopeMockHTTP/2.1")
		_, _ = fmt.Fprint(w, "<html><title>Mock Portal</title></html>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	httpPortInt, _ := strconv.Atoi(u.Port())
	httpPort := uint16(httpPortInt)

	// 3. Closed port picked dynamically.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := uint16(closedLn.Addr().(*net.TCPAddr).Port)
	_ = closedLn.Close()

	// Sample ARP file linking 127.0.0.1 to VMware OUI for metadata verification.
	arpPath := filepath.Join(t.TempDir(), "arp")
	_ = os.WriteFile(arpPath, []byte("IP HW Flags HWaddr Mask Dev\n127.0.0.1 0x1 0x2 00:50:56:11:22:33 * lo\n"), 0o600)

	spec, err := target.ParseTargets([]string{"127.0.0.1"}, nil, 16)
	if err != nil {
		t.Fatal(err)
	}

	svcDB := services.Load("")
	ouiDB := oui.Load("")
	hosts, _ := ScanPorts(context.Background(), spec, []uint16{sshPort, httpPort, closedPort}, Options{
		Concurrency:  16,
		ProbeTimeout: 1500 * time.Millisecond,
		GrabBanners:  true,
		NoDNS:        true,
		ARPTablePath: arpPath,
	}, svcDB, ouiDB)

	if len(hosts) != 1 {
		t.Fatalf("expected 1 host, got %d", len(hosts))
	}
	h := hosts[0]
	if h.Vendor != "VMware" {
		t.Fatalf("expected VMware vendor from ARP, got %q", h.Vendor)
	}
	if len(h.Ports) != 2 {
		t.Fatalf("expected 2 open ports, got %d: %+v", len(h.Ports), h.Ports)
	}

	foundSSH := false
	foundHTTP := false
	for _, p := range h.Ports {
		if p.Number == sshPort {
			foundSSH = true
			if p.Service != "ssh" || p.Product != "OpenSSH" || p.Version != "9.6p1" {
				t.Fatalf("unexpected SSH banner parse: %+v", p)
			}
		}
		if p.Number == httpPort {
			foundHTTP = true
			if p.Banner == "" {
				t.Fatalf("expected HTTP banner on port %d", httpPort)
			}
		}
	}
	if !foundSSH || !foundHTTP {
		t.Fatalf("missing expected ports: ssh=%v http=%v", foundSSH, foundHTTP)
	}
}

func TestNormalizeOptsClampsConcurrency(t *testing.T) {
	got := normalizeOpts(Options{Concurrency: 50000})
	if got.Concurrency != config.MaxConcurrency {
		t.Fatalf("expected concurrency clamped to %d, got %d", config.MaxConcurrency, got.Concurrency)
	}
}
