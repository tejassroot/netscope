package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/target"
)

func TestEngineFastAndHybridWithLocalServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "EngineTestTLS/1.0")
		_, _ = fmt.Fprint(w, "<title>Engine TLS App</title>")
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port := u.Port()

	eng := New()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// 1. Fast mode
	fastRes, err := eng.Run(ctx, ScanRequest{
		Targets:      []string{"127.0.0.1"},
		Mode:         "fast",
		Profile:      "standard",
		PortSpec:     port,
		Concurrency:  8,
		ProbeTimeout: 1500 * time.Millisecond,
		NoDNS:        true,
	})
	if err != nil {
		t.Fatalf("fast mode failed: %v", err)
	}
	if fastRes.Summary.HostsUp != 1 || fastRes.Summary.OpenPorts != 1 {
		t.Fatalf("unexpected fast summary: %+v", fastRes.Summary)
	}
	if len(fastRes.Hosts[0].TLS) == 0 || len(fastRes.Hosts[0].HTTP) == 0 {
		t.Fatalf("expected TLS and HTTP enrichment in fast mode: tls=%+v http=%+v", fastRes.Hosts[0].TLS, fastRes.Hosts[0].HTTP)
	}

	// 2. Hybrid mode (uses real nmap if installed)
	if !eng.NmapCaps.Available {
		t.Skip("nmap not installed; skipping live hybrid test")
	}
	hybRes, err := eng.Run(ctx, ScanRequest{
		Targets:      []string{"127.0.0.1"},
		Mode:         "hybrid",
		Profile:      "quick",
		PortSpec:     port,
		Concurrency:  8,
		ProbeTimeout: 1500 * time.Millisecond,
		NoDNS:        true,
	})
	if err != nil {
		t.Fatalf("hybrid mode failed: %v", err)
	}
	if hybRes.Summary.HostsUp != 1 || hybRes.Summary.OpenPorts != 1 {
		t.Fatalf("unexpected hybrid summary: %+v", hybRes.Summary)
	}
	if len(hybRes.Hosts[0].TLS) == 0 || len(hybRes.Hosts[0].HTTP) == 0 {
		t.Fatalf("expected TLS and HTTP enrichment in hybrid mode: tls=%+v http=%+v", hybRes.Hosts[0].TLS, hybRes.Hosts[0].HTTP)
	}
}

func TestBuildLiveSpecAndMergeDiscoveredMetadata(t *testing.T) {
	orig, err := target.ParseTargets([]string{"192.168.1.0/24"}, []string{"192.168.1.99"}, 1024)
	if err != nil {
		t.Fatal(err)
	}
	disc := []model.Host{
		{
			IP:        "192.168.1.1",
			MAC:       "52:54:00:11:22:33",
			Vendor:    "QEMU/KVM",
			Status:    "up",
			Hostnames: []model.Hostname{{Name: "gw.lan", Type: "PTR"}},
		},
		{
			IP:     "192.168.1.20",
			Status: "up",
		},
	}

	liveSpec, discMap := buildLiveSpec(disc, orig)
	if len(liveSpec.IPs) != 2 || len(discMap) != 2 {
		t.Fatalf("unexpected liveSpec/discMap sizes: %d / %d", len(liveSpec.IPs), len(discMap))
	}

	scanned := []model.Host{
		{
			IP:     "192.168.1.1",
			Status: "up",
			Ports:  []model.Port{{Number: 80, Protocol: "tcp", State: "open", Service: "http"}},
		},
	}
	merged := mergeDiscoveredMetadata(discMap, scanned)
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged hosts (including host with 0 open ports), got %d", len(merged))
	}
	if merged[0].MAC != "52:54:00:11:22:33" || merged[0].Vendor != "QEMU/KVM" || len(merged[0].Hostnames) != 1 {
		t.Fatalf("expected MAC/Vendor/Hostname preserved: %+v", merged[0])
	}
}
