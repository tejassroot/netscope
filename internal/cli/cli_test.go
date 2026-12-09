package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tejassroot/netscope/internal/model"
)

func TestCLIScanHistoryDiffAndDoctor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "<title>CLI Test Service</title>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := u.Port()

	tmp := t.TempDir()
	histDir := filepath.Join(tmp, "history")
	outDir := filepath.Join(tmp, "reports")

	var stdout, stderr bytes.Buffer

	// 1. doctor
	code := Run([]string{"doctor"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "NETSCOPE ENVIRONMENT CHECK") {
		t.Fatalf("doctor failed (code=%d): out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// 2. fast scan with flags after target + multi-format export
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{
		"scan", "127.0.0.1",
		"--mode", "fast",
		"-p", port,
		"--no-dns",
		"--no-color",
		"--history-dir", histDir,
		"--format", "terminal,json,html",
		"--out-dir", outDir,
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("scan failed (code=%d): out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "CLI Test Service") {
		t.Fatalf("expected HTTP title in terminal scan output:\n%s", stdout.String())
	}

	// 3. Second scan with --diff and JSON output
	stdout.Reset()
	stderr.Reset()
	jsonOut := filepath.Join(tmp, "second.json")
	code = Run([]string{
		"scan", "--mode", "fast", "-p", port, "--no-dns",
		"--history-dir", histDir, "--diff",
		"--format", "json", "-o", jsonOut,
		"127.0.0.1",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("second scan failed (code=%d): err=%s", code, stderr.String())
	}

	// 4. history list
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"history", "list", "--history-dir", histDir}, &stdout, &stderr)
	if code != 0 || strings.Count(stdout.String(), "127.0.0.1") < 2 {
		t.Fatalf("history list unexpected (code=%d): %s", code, stdout.String())
	}

	// 5. diff latest against JSON file
	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"diff", "--history-dir", histDir, "--format", "json", "latest", jsonOut}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("diff failed (code=%d): err=%s", code, stderr.String())
	}
	var diff model.ScanDiff
	if err := json.Unmarshal(stdout.Bytes(), &diff); err != nil {
		t.Fatalf("diff json invalid: %v\n%s", err, stdout.String())
	}
}

func TestCLIConfigExcludeFileImportAndCompletions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, "<title>Config Test App</title>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port := u.Port()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	_ = os.WriteFile(cfgPath, []byte(`{"mode":"fast","no_dns":true,"concurrency":32}`), 0o600)

	exclPath := filepath.Join(tmp, "excludes.txt")
	_ = os.WriteFile(exclPath, []byte("127.0.0.2\n"), 0o600)

	histDir := filepath.Join(tmp, "hist")
	var stdout, stderr bytes.Buffer

	// Test config precedence + exclude-file
	code := Run([]string{
		"scan", "--config", cfgPath, "--exclude-file", exclPath,
		"-p", port, "--no-color", "--history-dir", histDir,
		"127.0.0.1", "127.0.0.2",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("config scan failed (code=%d): out=%s err=%s", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(stdout.String(), "Config Test App") || strings.Contains(stdout.String(), "HOST 127.0.0.2") {
		t.Fatalf("unexpected scan output:\n%s", stdout.String())
	}

	// Test Nmap XML import with live --probe
	xmlPath := filepath.Join(tmp, "sample.xml")
	xmlBody := fmt.Sprintf(`<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.99">
  <host>
    <status state="up" reason="syn-ack"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="%s">
        <state state="open" reason="syn-ack"/>
        <service name="http" method="table" conf="3"/>
      </port>
    </ports>
  </host>
  <runstats><finished time="1733730006" elapsed="0.1" exit="success"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>`, port)
	_ = os.WriteFile(xmlPath, []byte(xmlBody), 0o600)

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"import", "--probe", "--no-color", "--history-dir", histDir, xmlPath}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "Config Test App") {
		t.Fatalf("import --probe failed (code=%d): out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// Test shell completion outputs
	for _, sh := range []string{"bash", "zsh", "fish"} {
		stdout.Reset()
		stderr.Reset()
		if code := Run([]string{"completion", sh}, &stdout, &stderr); code != 0 || stdout.Len() == 0 {
			t.Fatalf("completion %s failed (code=%d): err=%s", sh, code, stderr.String())
		}
	}
}
