// Package probe performs concurrent TLS certificate inspection and HTTP
// metadata/security-header collection for discovered open ports.
package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tejassroot/netscope/internal/model"
)

// Options configures concurrent TLS and HTTP enrichment probes.
type Options struct {
	Concurrency int
	Timeout     time.Duration
	ProbeTLS    bool
	ProbeHTTP   bool
	UserAgent   string
}

type probeTask struct {
	hostIdx int
	ip      string
	sni     string
	port    model.Port
	doTLS   bool
	doHTTP  bool
}

type probeOutcome struct {
	hostIdx int
	tlsInfo *model.TLSInfo
	httpInf *model.HTTPInfo
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

var tlsKnownPorts = map[uint16]bool{
	443: true, 465: true, 636: true, 989: true, 990: true,
	993: true, 995: true, 3389: true, 5986: true, 8443: true, 9443: true,
}

var httpKnownPorts = map[uint16]bool{
	80: true, 81: true, 443: true, 3000: true, 5000: true,
	8000: true, 8008: true, 8080: true, 8081: true, 8443: true,
	8888: true, 9000: true, 9090: true, 9443: true,
}

var nonHTTPTLSPorts = map[uint16]bool{
	465: true, 636: true, 989: true, 990: true, 993: true, 995: true, 3389: true,
}

// EnrichHosts inspects open TCP ports across hosts for TLS certificates and
// HTTP metadata concurrently, mutating hosts[i].TLS and hosts[i].HTTP.
func EnrichHosts(ctx context.Context, hosts []model.Host, opts Options) {
	if (!opts.ProbeTLS && !opts.ProbeHTTP) || len(hosts) == 0 {
		return
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 64
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "netscope/1.0"
	}

	var tasks []probeTask
	for hi, h := range hosts {
		sni := preferredHostname(h)
		for _, p := range h.Ports {
			if p.Protocol != "tcp" || p.State != "open" {
				continue
			}
			isTLS := opts.ProbeTLS && shouldProbeTLS(p)
			isHTTP := opts.ProbeHTTP && shouldProbeHTTP(p)
			if !isTLS && !isHTTP {
				continue
			}
			tasks = append(tasks, probeTask{
				hostIdx: hi,
				ip:      h.IP,
				sni:     sni,
				port:    p,
				doTLS:   isTLS,
				doHTTP:  isHTTP,
			})
		}
	}
	if len(tasks) == 0 {
		return
	}

	workers := min(opts.Concurrency, len(tasks))
	taskCh := make(chan probeTask, len(tasks))
	outCh := make(chan probeOutcome, len(tasks))

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range taskCh {
				if ctx.Err() != nil {
					return
				}
				out := runTask(ctx, t, opts)
				outCh <- out
			}
		}()
	}

	for _, t := range tasks {
		taskCh <- t
	}
	close(taskCh)

	go func() {
		wg.Wait()
		close(outCh)
	}()

	for out := range outCh {
		if out.tlsInfo != nil {
			hosts[out.hostIdx].TLS = append(hosts[out.hostIdx].TLS, *out.tlsInfo)
		}
		if out.httpInf != nil {
			hosts[out.hostIdx].HTTP = append(hosts[out.hostIdx].HTTP, *out.httpInf)
		}
	}
}

func runTask(ctx context.Context, t probeTask, opts Options) probeOutcome {
	out := probeOutcome{hostIdx: t.hostIdx}
	tlsSucceeded := false

	if t.doTLS {
		ti := inspectTLS(ctx, t.ip, t.sni, t.port.Number, opts.Timeout)
		if ti.Error == "" {
			tlsSucceeded = true
		}
		// Only record TLS error if port is explicitly marked SSL or standard HTTPS/TLS.
		if ti.Error == "" || t.port.Tunnel == "ssl" || tlsKnownPorts[t.port.Number] {
			out.tlsInfo = &ti
		}
	}

	if t.doHTTP && !nonHTTPTLSPorts[t.port.Number] {
		scheme := "http"
		if tlsSucceeded || t.port.Tunnel == "ssl" || strings.Contains(strings.ToLower(t.port.Service), "https") || t.port.Number == 443 || t.port.Number == 8443 || t.port.Number == 9443 {
			scheme = "https"
		}
		hi := inspectHTTP(ctx, t.ip, t.sni, t.port.Number, scheme, opts.Timeout, opts.UserAgent)
		// If plain HTTP hits 400 or a protocol error, check whether the port actually speaks TLS.
		if scheme == "http" && !t.doTLS && opts.ProbeTLS && (hi.Error != "" || hi.StatusCode == http.StatusBadRequest) {
			ti := inspectTLS(ctx, t.ip, t.sni, t.port.Number, opts.Timeout)
			if ti.Error == "" {
				out.tlsInfo = &ti
				hi = inspectHTTP(ctx, t.ip, t.sni, t.port.Number, "https", opts.Timeout, opts.UserAgent)
			}
		}
		if hi.Error == "" || httpKnownPorts[t.port.Number] || strings.Contains(strings.ToLower(t.port.Service), "http") {
			out.httpInf = &hi
		}
	}

	return out
}

func inspectTLS(ctx context.Context, ip, sni string, port uint16, timeout time.Duration) model.TLSInfo {
	info := model.TLSInfo{
		Port:       port,
		Protocol:   "tcp",
		ServerName: sni,
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			InsecureSkipVerify: true, // Intentional: inspect expired/self-signed/mismatched certs during audit.
			ServerName:         sni,
			MinVersion:         tls.VersionTLS10,
		},
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	conn, err := dialer.DialContext(pctx, "tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		info.Error = "unexpected non-TLS connection"
		return info
	}
	cs := tlsConn.ConnectionState()
	info.Version = tlsVersionName(cs.Version)
	info.CipherSuite = tls.CipherSuiteName(cs.CipherSuite)

	if cs.Version < tls.VersionTLS12 {
		info.Issues = append(info.Issues, fmt.Sprintf("deprecated %s negotiated", info.Version))
	}

	if len(cs.PeerCertificates) == 0 {
		info.Issues = append(info.Issues, "no peer certificate presented")
		return info
	}

	cert := cs.PeerCertificates[0]
	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.NotBefore = cert.NotBefore.UTC()
	info.NotAfter = cert.NotAfter.UTC()

	now := time.Now().UTC()
	info.DaysRemaining = int(cert.NotAfter.Sub(now).Hours() / 24)
	info.IsExpired = now.After(cert.NotAfter) || now.Before(cert.NotBefore)
	info.IsSelfSigned = isSelfSignedCert(cert)

	sum := sha256.Sum256(cert.Raw)
	info.FingerprintSHA256 = hex.EncodeToString(sum[:])

	for _, name := range cert.DNSNames {
		info.SANs = append(info.SANs, name)
	}
	for _, cip := range cert.IPAddresses {
		info.SANs = append(info.SANs, cip.String())
	}

	if info.IsExpired {
		info.Issues = append(info.Issues, "certificate expired or not yet valid")
	} else if info.DaysRemaining <= 30 {
		info.Issues = append(info.Issues, fmt.Sprintf("certificate expires in %d days", info.DaysRemaining))
	}
	if info.IsSelfSigned {
		info.Issues = append(info.Issues, "self-signed certificate")
	}
	verifyTarget := sni
	if verifyTarget == "" {
		verifyTarget = ip
	}
	if err := cert.VerifyHostname(verifyTarget); err != nil {
		info.Issues = append(info.Issues, fmt.Sprintf("hostname mismatch for %q", verifyTarget))
	}
	return info
}

func inspectHTTP(
	ctx context.Context,
	ip, hostHeader string,
	port uint16,
	scheme string,
	timeout time.Duration,
	userAgent string,
) model.HTTPInfo {
	targetHost := ip
	if hostHeader != "" {
		targetHost = hostHeader
	}
	rawURL := buildHTTPURL(scheme, targetHost, port)
	connectAddr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))

	info := model.HTTPInfo{
		Port:   port,
		Scheme: scheme,
		URL:    rawURL,
	}

	var redirects []string
	tr := &http.Transport{
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: timeout}
			// Pin initial target host connections to the scanned IP so virtual hosts work reliably.
			if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil && h == strings.Trim(targetHost, "[]") {
				return d.DialContext(dctx, network, connectAddr)
			}
			return d.DialContext(dctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // Intentional: inspect HTTP metadata on self-signed internal endpoints.
			ServerName:         hostHeader,
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			redirects = append(redirects, req.URL.String())
			return nil
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")

	resp, err := client.Do(req)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	defer resp.Body.Close()

	info.StatusCode = resp.StatusCode
	info.Server = strings.TrimSpace(resp.Header.Get("Server"))
	info.PoweredBy = strings.TrimSpace(resp.Header.Get("X-Powered-By"))
	info.ContentType = strings.TrimSpace(resp.Header.Get("Content-Type"))
	if len(redirects) > 0 {
		info.RedirectURL = redirects[len(redirects)-1]
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	info.Title = extractHTMLTitle(bodyBytes)

	checkHeaders := []string{
		"Content-Security-Policy",
		"X-Frame-Options",
		"X-Content-Type-Options",
		"Referrer-Policy",
	}
	if scheme == "https" {
		checkHeaders = append([]string{"Strict-Transport-Security"}, checkHeaders...)
	}
	for _, h := range checkHeaders {
		if resp.Header.Get(h) != "" {
			info.SecurityHeaders = append(info.SecurityHeaders, h)
		} else {
			info.MissingSecurityHeaders = append(info.MissingSecurityHeaders, h)
		}
	}
	return info
}

func shouldProbeTLS(p model.Port) bool {
	if p.Tunnel == "ssl" || tlsKnownPorts[p.Number] {
		return true
	}
	svc := strings.ToLower(p.Service)
	return strings.Contains(svc, "https") ||
		strings.Contains(svc, "ssl") ||
		strings.Contains(svc, "tls") ||
		strings.Contains(svc, "imaps") ||
		strings.Contains(svc, "pop3s") ||
		strings.Contains(svc, "smtps") ||
		strings.Contains(svc, "ldaps")
}

func shouldProbeHTTP(p model.Port) bool {
	if httpKnownPorts[p.Number] {
		return true
	}
	if strings.HasPrefix(p.Banner, "HTTP/1.") || strings.HasPrefix(p.Banner, "HTTP/2") {
		return true
	}
	svc := strings.ToLower(p.Service)
	return strings.Contains(svc, "http")
}

func preferredHostname(h model.Host) string {
	for _, hn := range h.Hostnames {
		if hn.Type == "user" && hn.Name != "" {
			return hn.Name
		}
	}
	for _, hn := range h.Hostnames {
		if hn.Name != "" {
			return hn.Name
		}
	}
	return ""
}

func buildHTTPURL(scheme, host string, port uint16) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return fmt.Sprintf("%s://%s/", scheme, host)
	}
	return fmt.Sprintf("%s://%s:%d/", scheme, host, port)
}

func extractHTMLTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	raw := html.UnescapeString(string(m[1]))
	fields := strings.Fields(raw)
	title := strings.Join(fields, " ")
	if len(title) > 120 {
		return title[:117] + "..."
	}
	return title
}

func isSelfSignedCert(cert *x509.Certificate) bool {
	if bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return true
	}
	return cert.CheckSignatureFrom(cert) == nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
