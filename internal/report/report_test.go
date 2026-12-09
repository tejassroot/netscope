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
