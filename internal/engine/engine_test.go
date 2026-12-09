package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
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
