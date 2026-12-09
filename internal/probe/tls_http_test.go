package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tejassroot/netscope/internal/model"
)

func TestEnrichHostsTLSAndHTTP(t *testing.T) {
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "NetscopeTLS/1.0")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = fmt.Fprint(w, "<html><head><title>Secure Admin &amp; Ops</title></head><body>ok</body></html>")
	}))
	defer tlsSrv.Close()

	u, err := url.Parse(tlsSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pInt, _ := strconv.Atoi(u.Port())

	hosts := []model.Host{
		{
			IP:     "127.0.0.1",
			Status: "up",
			Ports: []model.Port{
				{
					Number:   uint16(pInt),
					Protocol: "tcp",
					State:    "open",
					Service:  "https",
					Tunnel:   "ssl",
				},
			},
		},
	}

	EnrichHosts(context.Background(), hosts, Options{
		Concurrency: 4,
		Timeout:     2 * time.Second,
		ProbeTLS:    true,
		ProbeHTTP:   true,
	})

	if len(hosts[0].TLS) != 1 {
		t.Fatalf("expected 1 TLS entry, got %+v", hosts[0].TLS)
	}
	ti := hosts[0].TLS[0]
	if ti.Error != "" {
		t.Fatalf("unexpected TLS error: %s", ti.Error)
	}
	if !ti.IsSelfSigned || ti.FingerprintSHA256 == "" || ti.Version == "" {
		t.Fatalf("unexpected TLS metadata: %+v", ti)
	}

	if len(hosts[0].HTTP) != 1 {
		t.Fatalf("expected 1 HTTP entry, got %+v", hosts[0].HTTP)
	}
	hi := hosts[0].HTTP[0]
	if hi.Error != "" || hi.StatusCode != 200 || hi.Title != "Secure Admin & Ops" || hi.Server != "NetscopeTLS/1.0" {
		t.Fatalf("unexpected HTTP metadata: %+v", hi)
	}
	if len(hi.SecurityHeaders) != 1 || len(hi.MissingSecurityHeaders) == 0 {
		t.Fatalf("unexpected security header posture: %+v", hi)
	}
}

func TestHTTPNoCrossHostRedirectSSRF(t *testing.T) {
	var secretHits atomic.Int32
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHits.Add(1)
		_, _ = fmt.Fprint(w, "<title>Internal Secret</title>")
	}))
	defer secretSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretSrv.URL+"/metadata", http.StatusFound)
	}))
	defer redirSrv.Close()

	u, _ := url.Parse(redirSrv.URL)
	pInt, _ := strconv.Atoi(u.Port())

	hosts := []model.Host{
		{
			IP:     "127.0.0.1",
			Status: "up",
			Ports: []model.Port{
				{Number: uint16(pInt), Protocol: "tcp", State: "open", Service: "http"},
			},
		},
	}

	EnrichHosts(context.Background(), hosts, Options{
		Concurrency: 2,
		Timeout:     2 * time.Second,
		ProbeHTTP:   true,
	})

	if secretHits.Load() != 0 {
		t.Fatalf("expected cross-host redirect target not to be fetched, got %d hits", secretHits.Load())
	}
	if len(hosts[0].HTTP) != 1 {
		t.Fatalf("expected 1 HTTP entry, got %+v", hosts[0].HTTP)
	}
	hi := hosts[0].HTTP[0]
	if hi.Error != "" || hi.StatusCode != http.StatusFound || hi.RedirectURL != secretSrv.URL+"/metadata" {
		t.Fatalf("unexpected HTTP redirect capture: %+v", hi)
	}
}
