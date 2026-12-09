package target

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tejassroot/netscope/internal/services"
)

func TestParseTargetsCIDRRangeAndExcludes(t *testing.T) {
	spec, err := ParseTargets(
		[]string{"192.168.10.0/30", "10.0.0.5-8", "example.local"},
		[]string{"192.168.10.2", "10.0.0.6-7"},
		1024,
	)
	if err != nil {
		t.Fatalf("ParseTargets failed: %v", err)
	}

	// 192.168.10.0/30 -> .0,.1,.2,.3 minus .2 = 3
	// 10.0.0.5-8 -> .5,.6,.7,.8 minus .6,.7 = 2
	// Total IPs = 5
	if len(spec.IPs) != 5 {
		t.Fatalf("expected 5 IPs, got %d: %v", len(spec.IPs), spec.IPs)
	}
	if len(spec.Hostnames) != 1 || spec.Hostnames[0] != "example.local" {
		t.Fatalf("unexpected hostnames: %v", spec.Hostnames)
	}
}

func TestParseTargetsRejectsFlagInjectionAndHugeCIDR(t *testing.T) {
	if _, err := ParseTargets([]string{"-sS"}, nil, 1024); err == nil {
		t.Fatal("expected error for target starting with '-'")
	}
	if _, err := ParseTargets([]string{"10.0.0.0/8"}, nil, 1024); err == nil {
		t.Fatal("expected error for oversized CIDR exceeding maxExpand")
	}
}

func TestParsePortSpec(t *testing.T) {
	svcDB := services.Load("")

	ports, rangeStr, err := ParsePortSpec("443,80,22,81,82", svcDB)
	if err != nil {
		t.Fatalf("ParsePortSpec failed: %v", err)
	}
	if len(ports) != 5 {
		t.Fatalf("expected 5 ports, got %d", len(ports))
	}
	if rangeStr != "22,80-82,443" {
		t.Fatalf("expected 22,80-82,443, got %q", rangeStr)
	}

	topPorts, _, err := ParsePortSpec("top10", svcDB)
	if err != nil || len(topPorts) != 10 {
		t.Fatalf("expected top10 to yield 10 ports, got %d (err=%v)", len(topPorts), err)
	}

	if _, _, err := ParsePortSpec("70000", svcDB); err == nil {
		t.Fatal("expected error for port > 65535")
	}
}

func TestLoadTargetFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "targets.txt")
	content := "# comment\n127.0.0.1\n192.168.1.0/24 # inline\n\nscanme.local\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := LoadTargetFile(path)
	if err != nil {
		t.Fatalf("LoadTargetFile failed: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 targets, got %d: %v", len(got), got)
	}
}

func TestNmapRangeAndExcludeFormatting(t *testing.T) {
	spec, err := ParseTargets(
		[]string{"192.168.1.10-192.168.1.20", "192.168.1.250-192.168.2.5"},
		[]string{" 192.168.1.12-192.168.1.15 "},
		1024,
	)
	if err != nil {
		t.Fatalf("ParseTargets failed: %v", err)
	}
	wantArgs := []string{"192.168.1.10-20", "192.168.1.250-255", "192.168.2.0-5"}
	if len(spec.NmapArgs) != len(wantArgs) {
		t.Fatalf("expected NmapArgs %v, got %v", wantArgs, spec.NmapArgs)
	}
	for i := range wantArgs {
		if spec.NmapArgs[i] != wantArgs[i] {
			t.Fatalf("NmapArgs[%d]: expected %q, got %q", i, wantArgs[i], spec.NmapArgs[i])
		}
	}
	if len(spec.NmapExcludes) != 1 || spec.NmapExcludes[0] != "192.168.1.12-15" {
		t.Fatalf("expected NmapExcludes [192.168.1.12-15], got %v", spec.NmapExcludes)
	}
}
