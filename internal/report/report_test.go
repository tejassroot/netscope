package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tejassroot/netscope/internal/model"
)

func TestRenderAllFormatsAndHTMLEscaping(t *testing.T) {
	res := &model.ScanResult{
		SchemaVersion: model.SchemaVersion,
		ID:            "test-scan-01",
		CreatedAt:     time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC),
		DurationSec:   1.25,
		Mode:          "hybrid",
		Profile:       "quick",
		Targets:       []string{"127.0.0.1"},
		Hosts: []model.Host{
			{
				IP:     "127.0.0.1",
				Status: "up",
				MAC:    "52:54:00:11:22:33",
				Vendor: "QEMU/KVM",
				Ports: []model.Port{
					{Number: 80, Protocol: "tcp", State: "open", Service: "http", Product: "nginx", Version: "1.24"},
				},
				HTTP: []model.HTTPInfo{
					{
						Port:       80,
						Scheme:     "http",
						URL:        "http://127.0.0.1/",
						StatusCode: 200,
						Title:      `<script>alert("xss")</script>`,
						Server:     "nginx",
					},
				},
			},
		},
	}
	res.Normalize()

	for _, f := range SupportedFormats {
		var buf bytes.Buffer
		if err := RenderScan(&buf, res, nil, f, true); err != nil {
			t.Fatalf("RenderScan(%s) failed: %v", f, err)
		}
		out := buf.String()
		if len(out) == 0 {
			t.Fatalf("RenderScan(%s) returned empty output", f)
		}
		if f == "json" {
			var decoded model.ScanResult
			if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
				t.Fatalf("JSON output invalid: %v", err)
			}
		}
		if f == "html" && strings.Contains(out, "<script>alert") {
			t.Fatal("HTML report must escape untrusted page titles")
		}
	}
}

func TestReportSanitizationAndHTMLDiff(t *testing.T) {
	res := &model.ScanResult{
		SchemaVersion: model.SchemaVersion,
		ID:            "sanitize-test",
		CreatedAt:     time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Mode:          "fast",
		Profile:       "quick",
		Targets:       []string{"127.0.0.1"},
		Hosts: []model.Host{
			{
				IP:     "127.0.0.1",
				Status: "up",
				OS:     "+Linux",
				Ports:  []model.Port{{Number: 80, Protocol: "tcp", State: "open", Service: "http"}},
				HTTP: []model.HTTPInfo{
					{
						Port:       80,
						Scheme:     "http",
						URL:        "http://127.0.0.1/",
						StatusCode: 200,
						Title:      "=CMD|'/C calc'!A0\x1b[31mEvil`Pipe|",
						Server:     "@evil-srv\x1b[2J",
					},
				},
			},
		},
	}
	res.Normalize()

	var termBuf, csvBuf, mdBuf bytes.Buffer
	if err := RenderScan(&termBuf, res, nil, "terminal", true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(termBuf.String(), "\x1b") {
		t.Fatalf("terminal output leaked ANSI escape sequence: %q", termBuf.String())
	}

	if err := RenderScan(&csvBuf, res, nil, "csv", true); err != nil {
		t.Fatal(err)
	}
	csvOut := csvBuf.String()
	if !strings.Contains(csvOut, "'=CMD") || !strings.Contains(csvOut, "'@evil-srv") || !strings.Contains(csvOut, "'+Linux") {
		t.Fatalf("CSV output did not neutralize formula cells:\n%s", csvOut)
	}

	if err := RenderScan(&mdBuf, res, nil, "md", true); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(mdBuf.String(), "`Pipe") {
		t.Fatalf("Markdown output did not sanitize backticks:\n%s", mdBuf.String())
	}

	diff := &model.ScanDiff{
		BaselineID: "base",
		CurrentID:  "curr",
		AddedHosts: []model.Host{{IP: "10.0.0.2", Status: "up"}},
		RemovedHosts: []model.Host{
			{IP: "10.0.0.3", Status: "up"},
		},
		ModifiedHosts: []model.HostDiff{
			{
				IP:         "10.0.0.1",
				AddedPorts: []model.Port{{Number: 8443, Protocol: "tcp", State: "open", Service: "https"}},
			},
		},
	}
	diff.Summary.AddedHosts = 1
	diff.Summary.RemovedHosts = 1
	diff.Summary.ModifiedHosts = 1

	var htmlBuf bytes.Buffer
	if err := RenderDiff(&htmlBuf, diff, "html", true); err != nil {
		t.Fatal(err)
	}
	htmlOut := htmlBuf.String()
	if !strings.Contains(htmlOut, "10.0.0.3") || !strings.Contains(htmlOut, "8443/tcp") {
		t.Fatalf("HTML diff output missing removed/modified host details:\n%s", htmlOut)
	}
}
