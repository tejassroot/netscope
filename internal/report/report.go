// Package report renders scan results and diffs to terminal tables, JSON,
// CSV, Markdown, and self-contained HTML reports.
package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tejassroot/netscope/internal/model"
)

// SupportedFormats lists valid output format identifiers.
var SupportedFormats = []string{"terminal", "json", "csv", "md", "html"}

// NormalizeFormats parses and validates a comma-separated list of formats.
func NormalizeFormats(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{"terminal"}, nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(raw, ",") {
		f := strings.ToLower(strings.TrimSpace(part))
		if f == "" {
			continue
		}
		if f == "markdown" {
			f = "md"
		}
		if f == "txt" || f == "table" {
			f = "terminal"
		}
		valid := false
		for _, sf := range SupportedFormats {
			if f == sf {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("unsupported report format %q (supported: terminal, json, csv, md, html)", f)
		}
		if _, ok := seen[f]; !ok {
			seen[f] = struct{}{}
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return []string{"terminal"}, nil
	}
	return out, nil
}

// WriteReports renders all requested formats either to stdout or to output files.
func WriteReports(
	res *model.ScanResult,
	diff *model.ScanDiff,
	formats []string,
	outPath, outDir string,
	noColor bool,
	stdout io.Writer,
) ([]string, error) {
	var written []string
	multi := len(formats) > 1

	for _, f := range formats {
		var buf bytes.Buffer
		useColor := !noColor && f == "terminal" && outPath == "" && outDir == ""
		if err := RenderScan(&buf, res, diff, f, !useColor); err != nil {
			return written, err
		}

		targetPath := resolveOutputPath(f, res.ID, outPath, outDir, multi)
		if targetPath == "" {
			if _, err := io.Copy(stdout, &buf); err != nil {
				return written, err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
			return written, fmt.Errorf("create output directory: %w", err)
		}
		if err := os.WriteFile(targetPath, buf.Bytes(), 0o600); err != nil {
			return written, fmt.Errorf("write %s report: %w", f, err)
		}
		written = append(written, targetPath)
	}
	return written, nil
}

// RenderScan renders a ScanResult (plus optional ScanDiff) in the specified format.
func RenderScan(w io.Writer, res *model.ScanResult, diff *model.ScanDiff, format string, noColor bool) error {
	switch format {
	case "terminal":
		return renderTerminalScan(w, res, diff, noColor)
	case "json":
		return renderJSONScan(w, res, diff)
	case "csv":
		return renderCSVScan(w, res)
	case "md":
		return renderMarkdownScan(w, res, diff)
	case "html":
		return renderHTMLScan(w, res, diff)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

// RenderDiff renders a standalone ScanDiff in the requested format.
func RenderDiff(w io.Writer, diff *model.ScanDiff, format string, noColor bool) error {
	switch format {
	case "terminal":
		return renderTerminalDiff(w, diff, noColor)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(diff)
	case "md":
		return renderMarkdownDiff(w, diff)
	case "csv":
		return renderCSVDiff(w, diff)
	case "html":
		return renderHTMLDiff(w, diff)
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func resolveOutputPath(format, scanID, outPath, outDir string, multi bool) string {
	ext := formatExtension(format)
	if outPath != "" {
		if !multi {
			return outPath
		}
		if format == "terminal" {
			return ""
		}
		base := strings.TrimSuffix(outPath, filepath.Ext(outPath))
		return base + "." + ext
	}
	if outDir != "" {
		if format == "terminal" {
			return ""
		}
		name := scanID
		if name == "" {
			name = "scan_" + time.Now().UTC().Format("20060102T150405Z")
		}
		return filepath.Join(outDir, name+"."+ext)
	}
	return ""
}

func formatExtension(format string) string {
	if format == "terminal" {
		return "txt"
	}
	return format
}

type palette struct {
	bold, dim, cyan, green, yellow, red, reset string
}

func getPalette(noColor bool) palette {
	if noColor {
		return palette{}
	}
	return palette{
		bold:   "\033[1m",
		dim:    "\033[2m",
		cyan:   "\033[36m",
		green:  "\033[32m",
		yellow: "\033[33m",
		red:    "\033[31m",
		reset:  "\033[0m",
	}
}

func renderTerminalScan(w io.Writer, res *model.ScanResult, diff *model.ScanDiff, noColor bool) error {
	c := getPalette(noColor)

	fmt.Fprintf(w, "%sNETSCOPE SCAN REPORT%s\n", c.bold+c.cyan, c.reset)
	fmt.Fprintf(w, "Scan ID:   %s\n", termSafe(res.ID))
	fmt.Fprintf(w, "Targets:   %s\n", termSafe(strings.Join(res.Targets, ", ")))
	fmt.Fprintf(w, "Mode:      %s (profile: %s)\n", termSafe(res.Mode), termSafe(res.Profile))
	if res.NmapVersion != "" {
		fmt.Fprintf(w, "Engine:    %s\n", termSafe(res.NmapVersion))
	}
	fmt.Fprintf(w, "Timestamp: %s (duration: %.2fs)\n", res.CreatedAt.Format(time.RFC3339), res.DurationSec)
	fmt.Fprintf(w, "Summary:   %s%d hosts up%s / %d total | %s%d open ports%s | %d services | %d TLS (%d issues) | %d HTTP\n\n",
		c.green, res.Summary.HostsUp, c.reset, res.Summary.HostsTotal,
		c.bold, res.Summary.OpenPorts, c.reset,
		res.Summary.ServicesCount, res.Summary.TLSCount, res.Summary.TLSIssues, res.Summary.HTTPCount,
	)

	if len(res.Hosts) == 0 {
		fmt.Fprintln(w, "No live hosts or open ports discovered.")
	} else {
		fmt.Fprintf(w, "%sDISCOVERED HOSTS%s\n", c.bold, c.reset)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "IP\tSTATUS\tHOSTNAME\tMAC\tVENDOR\tOS\tOPEN PORTS")
		for _, h := range res.Hosts {
			if h.Status == "down" {
				continue
			}
			var openList []string
			for _, p := range h.Ports {
				if p.State == "open" {
					openList = append(openList, fmt.Sprintf("%d/%s", p.Number, p.Protocol))
				}
			}
			portsStr := "-"
			if len(openList) > 0 {
				if len(openList) > 10 {
					portsStr = strings.Join(openList[:10], ",") + fmt.Sprintf(" (+%d)", len(openList)-10)
				} else {
					portsStr = strings.Join(openList, ",")
				}
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
				termSafe(h.IP), termSafe(h.Status), valueOrDash(termSafe(joinHostnames(h))),
				valueOrDash(termSafe(h.MAC)), valueOrDash(termSafe(h.Vendor)),
				valueOrDash(termSafe(h.OS)), portsStr,
			)
		}
		_ = tw.Flush()
		fmt.Fprintln(w)

		for _, h := range res.Hosts {
			if h.Status == "down" || len(h.Ports) == 0 {
				continue
			}
			hdr := termSafe(h.IP)
			if hn := termSafe(joinHostnames(h)); hn != "" {
				hdr += " (" + hn + ")"
			}
			fmt.Fprintf(w, "%sHOST %s%s\n", c.bold+c.cyan, hdr, c.reset)
			ptw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
			fmt.Fprintln(ptw, "PORT\tSTATE\tSERVICE\tVERSION / PRODUCT\tDETAILS")
			for _, p := range h.Ports {
				ver := strings.TrimSpace(strings.TrimSpace(p.Product + " " + p.Version))
				if p.ExtraInfo != "" {
					if ver != "" {
						ver += " (" + p.ExtraInfo + ")"
					} else {
						ver = p.ExtraInfo
					}
				}
				details := p.Banner
				if details == "" && len(p.CPEs) > 0 {
					details = p.CPEs[0]
				}
				details = singleLine(details, 64)
				fmt.Fprintf(ptw, "%d/%s\t%s\t%s\t%s\t%s\n",
					p.Number, termSafe(p.Protocol), termSafe(p.State),
					valueOrDash(termSafe(p.Service)), valueOrDash(termSafe(ver)), valueOrDash(details),
				)
			}
			_ = ptw.Flush()

			if len(h.TLS) > 0 {
				fmt.Fprintf(w, "  %sTLS Certificates:%s\n", c.bold, c.reset)
				for _, t := range h.TLS {
					if t.Error != "" {
						fmt.Fprintf(w, "    - %d/tcp: error: %s\n", t.Port, termSafe(t.Error))
						continue
					}
					issueTag := c.green + "OK" + c.reset
					if len(t.Issues) > 0 {
						issueTag = c.yellow + termSafe(strings.Join(t.Issues, "; ")) + c.reset
					}
					fmt.Fprintf(w, "    - %d/tcp: %s | %s | Subject: %s | Expires: %s (%dd) | %s\n",
						t.Port, termSafe(t.Version), termSafe(t.CipherSuite), termSafe(t.Subject),
						t.NotAfter.Format("2006-01-02"), t.DaysRemaining, issueTag,
					)
				}
			}

			if len(h.HTTP) > 0 {
				fmt.Fprintf(w, "  %sHTTP Endpoints:%s\n", c.bold, c.reset)
				for _, hp := range h.HTTP {
					if hp.Error != "" {
						fmt.Fprintf(w, "    - %s: error: %s\n", termSafe(hp.URL), termSafe(hp.Error))
						continue
					}
					fmt.Fprintf(w, "    - %s -> %d | Title: %q | Server: %s | Missing SecHeaders: %s\n",
						termSafe(hp.URL), hp.StatusCode, valueOrDash(termSafe(hp.Title)), valueOrDash(termSafe(hp.Server)),
						valueOrDash(termSafe(strings.Join(hp.MissingSecurityHeaders, ", "))),
					)
				}
			}
			fmt.Fprintln(w)
		}
	}

	if diff != nil {
		if err := renderTerminalDiff(w, diff, noColor); err != nil {
			return err
		}
	}

	if len(res.Warnings) > 0 {
		fmt.Fprintf(w, "%sWARNINGS%s\n", c.yellow+c.bold, c.reset)
		for _, warn := range res.Warnings {
			fmt.Fprintf(w, "  - %s\n", warn)
		}
	}
	return nil
}

func renderTerminalDiff(w io.Writer, diff *model.ScanDiff, noColor bool) error {
	c := getPalette(noColor)
	fmt.Fprintf(w, "%sSCAN DIFF (%s -> %s)%s\n", c.bold+c.cyan, diff.BaselineID, diff.CurrentID, c.reset)
	fmt.Fprintf(w, "Summary: +%d added hosts | -%d removed hosts | ~%d modified hosts | +%d new open ports | -%d closed ports | %d TLS changes\n",
		diff.Summary.AddedHosts, diff.Summary.RemovedHosts, diff.Summary.ModifiedHosts,
		diff.Summary.NewOpenPorts, diff.Summary.ClosedPorts, diff.Summary.TLSChanges,
	)

	if diff.Summary.AddedHosts == 0 && diff.Summary.RemovedHosts == 0 && diff.Summary.ModifiedHosts == 0 {
		fmt.Fprintln(w, "No changes detected compared to baseline.")
		return nil
	}

	for _, ah := range diff.AddedHosts {
		fmt.Fprintf(w, "  %s+ HOST %s%s (%d open ports)\n", c.green, ah.IP, c.reset, countOpen(ah.Ports))
	}
	for _, rh := range diff.RemovedHosts {
		fmt.Fprintf(w, "  %s- HOST %s%s (removed/down)\n", c.red, rh.IP, c.reset)
	}
	for _, mh := range diff.ModifiedHosts {
		fmt.Fprintf(w, "  %s~ HOST %s%s\n", c.yellow, mh.IP, c.reset)
		for _, ap := range mh.AddedPorts {
			fmt.Fprintf(w, "      %s+ %d/%s (%s %s)%s\n", c.green, ap.Number, ap.Protocol, ap.Service, ap.Version, c.reset)
		}
		for _, rp := range mh.RemovedPorts {
			fmt.Fprintf(w, "      %s- %d/%s (%s)%s\n", c.red, rp.Number, rp.Protocol, rp.Service, c.reset)
		}
		for _, cp := range mh.ChangedPorts {
			fmt.Fprintf(w, "      ~ %d/%s: state %s->%s | service %s %s -> %s %s\n",
				cp.Port, cp.Protocol, cp.OldState, cp.NewState, cp.OldService, cp.OldVersion, cp.NewService, cp.NewVersion)
		}
		if mh.OSChanged {
			fmt.Fprintf(w, "      ~ OS: %q -> %q\n", mh.OldOS, mh.NewOS)
		}
		for _, tn := range mh.TLSNotes {
			fmt.Fprintf(w, "      ~ TLS: %s\n", tn)
		}
	}
	fmt.Fprintln(w)
	return nil
}

func renderJSONScan(w io.Writer, res *model.ScanResult, diff *model.ScanDiff) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if diff == nil {
		return enc.Encode(res)
	}
	payload := struct {
		Scan *model.ScanResult `json:"scan"`
		Diff *model.ScanDiff   `json:"diff"`
	}{
		Scan: res,
		Diff: diff,
	}
	return enc.Encode(payload)
}

func renderCSVScan(w io.Writer, res *model.ScanResult) error {
	cw := csv.NewWriter(w)
	header := []string{
		"ip", "status", "hostnames", "mac", "vendor", "os",
		"port", "protocol", "state", "service", "product", "version",
		"tls_version", "tls_subject", "tls_expires", "tls_issues",
		"http_url", "http_status", "http_title", "http_server",
	}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, h := range res.Hosts {
		tlsByPort := make(map[uint16]model.TLSInfo, len(h.TLS))
		for _, t := range h.TLS {
			tlsByPort[t.Port] = t
		}
		httpByPort := make(map[uint16]model.HTTPInfo, len(h.HTTP))
		for _, hp := range h.HTTP {
			httpByPort[hp.Port] = hp
		}

		if len(h.Ports) == 0 {
			row := csvSafeRow([]string{
				h.IP, h.Status, joinHostnames(h), h.MAC, h.Vendor, h.OS,
				"", "", "", "", "", "", "", "", "", "", "", "", "", "",
			})
			if err := cw.Write(row); err != nil {
				return err
			}
			continue
		}

		for _, p := range h.Ports {
			ti := tlsByPort[p.Number]
			hi := httpByPort[p.Number]
			exp := ""
			if !ti.NotAfter.IsZero() {
				exp = ti.NotAfter.Format(time.RFC3339)
			}
			statusStr := ""
			if hi.StatusCode > 0 {
				statusStr = strconv.Itoa(hi.StatusCode)
			}
			row := csvSafeRow([]string{
				h.IP, h.Status, joinHostnames(h), h.MAC, h.Vendor, h.OS,
				strconv.Itoa(int(p.Number)), p.Protocol, p.State, p.Service, p.Product, p.Version,
				ti.Version, ti.Subject, exp, strings.Join(ti.Issues, "; "),
				hi.URL, statusStr, hi.Title, hi.Server,
			})
			if err := cw.Write(row); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}

func renderCSVDiff(w io.Writer, diff *model.ScanDiff) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"change_type", "ip", "port", "protocol", "detail"}); err != nil {
		return err
	}
	for _, h := range diff.AddedHosts {
		_ = cw.Write(csvSafeRow([]string{"added_host", h.IP, "", "", fmt.Sprintf("%d open ports", countOpen(h.Ports))}))
	}
	for _, h := range diff.RemovedHosts {
		_ = cw.Write(csvSafeRow([]string{"removed_host", h.IP, "", "", "host removed or down"}))
	}
	for _, mh := range diff.ModifiedHosts {
		for _, ap := range mh.AddedPorts {
			_ = cw.Write(csvSafeRow([]string{"added_port", mh.IP, strconv.Itoa(int(ap.Number)), ap.Protocol, ap.Service + " " + ap.Version}))
		}
		for _, rp := range mh.RemovedPorts {
			_ = cw.Write(csvSafeRow([]string{"removed_port", mh.IP, strconv.Itoa(int(rp.Number)), rp.Protocol, rp.Service}))
		}
		for _, cp := range mh.ChangedPorts {
			_ = cw.Write(csvSafeRow([]string{"changed_port", mh.IP, strconv.Itoa(int(cp.Port)), cp.Protocol,
				fmt.Sprintf("%s->%s (%s %s -> %s %s)", cp.OldState, cp.NewState, cp.OldService, cp.OldVersion, cp.NewService, cp.NewVersion)}))
		}
	}
	cw.Flush()
	return cw.Error()
}

func renderMarkdownScan(w io.Writer, res *model.ScanResult, diff *model.ScanDiff) error {
	fmt.Fprintf(w, "# Netscope Scan Report (`%s`)\n\n", res.ID)
	fmt.Fprintf(w, "- **Targets:** `%s`\n", strings.Join(res.Targets, "`, `"))
	fmt.Fprintf(w, "- **Mode / Profile:** `%s` / `%s`\n", res.Mode, res.Profile)
	if res.NmapVersion != "" {
		fmt.Fprintf(w, "- **Engine:** %s\n", res.NmapVersion)
	}
	fmt.Fprintf(w, "- **Timestamp:** %s (%.2fs)\n", res.CreatedAt.Format(time.RFC3339), res.DurationSec)
	fmt.Fprintf(w, "- **Summary:** %d hosts up / %d total, %d open ports, %d services, %d TLS certs (%d issues), %d HTTP endpoints\n\n",
		res.Summary.HostsUp, res.Summary.HostsTotal, res.Summary.OpenPorts, res.Summary.ServicesCount,
		res.Summary.TLSCount, res.Summary.TLSIssues, res.Summary.HTTPCount,
	)

	fmt.Fprint(w, "## Host Inventory\n\n")
	fmt.Fprintln(w, "| IP | Status | Hostname | MAC | Vendor | OS | Open Ports |")
	fmt.Fprintln(w, "|---|---|---|---|---|---|---|")
	for _, h := range res.Hosts {
		if h.Status == "down" {
			continue
		}
		var openPorts []string
		for _, p := range h.Ports {
			if p.State == "open" {
				openPorts = append(openPorts, fmt.Sprintf("%d/%s", p.Number, p.Protocol))
			}
		}
		fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s |\n",
			mdEscape(h.IP), mdEscape(h.Status), mdEscape(valueOrDash(joinHostnames(h))),
			mdEscape(valueOrDash(h.MAC)), mdEscape(valueOrDash(h.Vendor)),
			mdEscape(valueOrDash(h.OS)), mdEscape(valueOrDash(strings.Join(openPorts, ", "))),
		)
	}
	fmt.Fprintln(w)

	for _, h := range res.Hosts {
		if h.Status == "down" || len(h.Ports) == 0 {
			continue
		}
		fmt.Fprintf(w, "### Host `%s`\n\n", h.IP)
		fmt.Fprintln(w, "| Port | State | Service | Product / Version | Banner / CPE |")
		fmt.Fprintln(w, "|---|---|---|---|---|")
		for _, p := range h.Ports {
			pv := strings.TrimSpace(p.Product + " " + p.Version)
			detail := singleLine(p.Banner, 80)
			if detail == "" && len(p.CPEs) > 0 {
				detail = p.CPEs[0]
			}
			fmt.Fprintf(w, "| %d/%s | %s | %s | %s | %s |\n",
				p.Number, p.Protocol, p.State, mdEscape(valueOrDash(p.Service)),
				mdEscape(valueOrDash(pv)), mdEscape(valueOrDash(detail)),
			)
		}
		fmt.Fprintln(w)

		if len(h.TLS) > 0 {
			fmt.Fprint(w, "**TLS Certificates:**\n\n")
			for _, t := range h.TLS {
				if t.Error != "" {
					fmt.Fprintf(w, "- `%d/tcp`: Error: %s\n", t.Port, mdEscape(t.Error))
					continue
				}
				issues := "None"
				if len(t.Issues) > 0 {
					issues = mdEscape(strings.Join(t.Issues, "; "))
				}
				fmt.Fprintf(w, "- `%d/tcp`: %s (%s), Subject: `%s`, Expires: %s (%dd), Issues: %s\n",
					t.Port, mdEscape(t.Version), mdEscape(t.CipherSuite), mdEscape(t.Subject), t.NotAfter.Format("2006-01-02"), t.DaysRemaining, issues)
			}
			fmt.Fprintln(w)
		}

		if len(h.HTTP) > 0 {
			fmt.Fprint(w, "**HTTP Endpoints:**\n\n")
			for _, hp := range h.HTTP {
				if hp.Error != "" {
					fmt.Fprintf(w, "- `%s`: Error: %s\n", mdEscape(hp.URL), mdEscape(hp.Error))
					continue
				}
				fmt.Fprintf(w, "- `%s`: HTTP %d, Title: %q, Server: `%s`, Missing Security Headers: `%s`\n",
					mdEscape(hp.URL), hp.StatusCode, mdEscape(hp.Title), mdEscape(valueOrDash(hp.Server)),
					mdEscape(valueOrDash(strings.Join(hp.MissingSecurityHeaders, ", "))))
			}
			fmt.Fprintln(w)
		}
	}

	if diff != nil {
		if err := renderMarkdownDiff(w, diff); err != nil {
			return err
		}
	}
	return nil
}

func renderMarkdownDiff(w io.Writer, diff *model.ScanDiff) error {
	fmt.Fprintf(w, "## Diff Summary (`%s` -> `%s`)\n\n", diff.BaselineID, diff.CurrentID)
	fmt.Fprintf(w, "- Added hosts: %d\n- Removed hosts: %d\n- Modified hosts: %d\n- New open ports: %d\n- Closed ports: %d\n- TLS changes: %d\n\n",
		diff.Summary.AddedHosts, diff.Summary.RemovedHosts, diff.Summary.ModifiedHosts,
		diff.Summary.NewOpenPorts, diff.Summary.ClosedPorts, diff.Summary.TLSChanges,
	)
	for _, ah := range diff.AddedHosts {
		fmt.Fprintf(w, "- **+ Added Host** `%s` (%d open ports)\n", ah.IP, countOpen(ah.Ports))
	}
	for _, rh := range diff.RemovedHosts {
		fmt.Fprintf(w, "- **- Removed Host** `%s`\n", rh.IP)
	}
	for _, mh := range diff.ModifiedHosts {
		fmt.Fprintf(w, "- **~ Modified Host** `%s`\n", mh.IP)
		for _, ap := range mh.AddedPorts {
			fmt.Fprintf(w, "  - `+` Port `%d/%s` (%s %s)\n", ap.Number, ap.Protocol, ap.Service, ap.Version)
		}
		for _, rp := range mh.RemovedPorts {
			fmt.Fprintf(w, "  - `-` Port `%d/%s` (%s)\n", rp.Number, rp.Protocol, rp.Service)
		}
		for _, cp := range mh.ChangedPorts {
			fmt.Fprintf(w, "  - `~` Port `%d/%s`: `%s -> %s` (%s %s -> %s %s)\n",
				cp.Port, cp.Protocol, cp.OldState, cp.NewState, cp.OldService, cp.OldVersion, cp.NewService, cp.NewVersion)
		}
		for _, tn := range mh.TLSNotes {
			fmt.Fprintf(w, "  - `~` TLS: %s\n", tn)
		}
	}
	return nil
}

var htmlScanTmpl = template.Must(template.New("scan").Funcs(template.FuncMap{
	"join":          strings.Join,
	"joinHostnames": joinHostnames,
	"valueOrDash":   valueOrDash,
	"formatTime": func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"formatDate": func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return t.UTC().Format("2006-01-02")
	},
	"singleLine": func(s string) string {
		return singleLine(s, 100)
	},
	"countOpen": countOpen,
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Netscope Report - {{.Scan.ID}}</title>
<style>
  :root { --bg: #0f172a; --card: #1e293b; --border: #334155; --text: #e2e8f0; --muted: #94a3b8; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --bad: #ef4444; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }
  .wrap { max-width: 1200px; margin: 0 auto; }
  h1, h2, h3 { margin: 0 0 12px; font-weight: 600; }
  h1 { color: var(--accent); font-size: 1.6rem; }
  h2 { margin-top: 28px; font-size: 1.2rem; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  .meta { color: var(--muted); font-size: 0.9rem; margin-bottom: 20px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px; }
  .card .label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; }
  .card .val { font-size: 1.5rem; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-bottom: 18px; font-size: 0.9rem; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { background: #162032; color: var(--accent); font-weight: 600; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.78rem; font-weight: 600; }
  .ok { background: rgba(34,197,94,0.18); color: #4ade80; }
  .warn { background: rgba(245,158,11,0.18); color: #fbbf24; }
  .bad { background: rgba(239,68,68,0.18); color: #f87171; }
  code { background: #0b1220; padding: 2px 5px; border-radius: 4px; font-size: 0.85em; }
  .host-box { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 16px; margin-bottom: 18px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>Netscope Network Scan Report</h1>
  <div class="meta">
    ID: <code>{{.Scan.ID}}</code> | Targets: <code>{{join .Scan.Targets ", "}}</code> | Mode: <code>{{.Scan.Mode}}</code> ({{.Scan.Profile}}) | Generated: {{formatTime .Scan.CreatedAt}} ({{printf "%.2fs" .Scan.DurationSec}})
  </div>

  <div class="cards">
    <div class="card"><div class="label">Hosts Up</div><div class="val">{{.Scan.Summary.HostsUp}} / {{.Scan.Summary.HostsTotal}}</div></div>
    <div class="card"><div class="label">Open Ports</div><div class="val">{{.Scan.Summary.OpenPorts}}</div></div>
    <div class="card"><div class="label">Services</div><div class="val">{{.Scan.Summary.ServicesCount}}</div></div>
    <div class="card"><div class="label">TLS Endpoints</div><div class="val">{{.Scan.Summary.TLSCount}}</div></div>
    <div class="card"><div class="label">TLS Issues</div><div class="val">{{.Scan.Summary.TLSIssues}}</div></div>
    <div class="card"><div class="label">HTTP Endpoints</div><div class="val">{{.Scan.Summary.HTTPCount}}</div></div>
  </div>

  {{if .Diff}}
  <h2>History Diff ({{.Diff.BaselineID}} &rarr; {{.Diff.CurrentID}})</h2>
  <div class="cards">
    <div class="card"><div class="label">Added Hosts</div><div class="val">+{{.Diff.Summary.AddedHosts}}</div></div>
    <div class="card"><div class="label">Removed Hosts</div><div class="val">-{{.Diff.Summary.RemovedHosts}}</div></div>
    <div class="card"><div class="label">Modified Hosts</div><div class="val">~{{.Diff.Summary.ModifiedHosts}}</div></div>
    <div class="card"><div class="label">New Open Ports</div><div class="val">+{{.Diff.Summary.NewOpenPorts}}</div></div>
    <div class="card"><div class="label">Closed Ports</div><div class="val">-{{.Diff.Summary.ClosedPorts}}</div></div>
  </div>
  {{if or .Diff.AddedHosts .Diff.RemovedHosts .Diff.ModifiedHosts}}
  <table>
    <thead><tr><th>Change</th><th>Host</th><th>Details</th></tr></thead>
    <tbody>
    {{range .Diff.AddedHosts}}
      <tr><td><span class="badge ok">+ Added</span></td><td><code>{{.IP}}</code></td><td>{{countOpen .Ports}} open port(s)</td></tr>
    {{end}}
    {{range .Diff.RemovedHosts}}
      <tr><td><span class="badge bad">- Removed</span></td><td><code>{{.IP}}</code></td><td>Host removed or down</td></tr>
    {{end}}
    {{range .Diff.ModifiedHosts}}
      <tr>
        <td><span class="badge warn">~ Modified</span></td>
        <td><code>{{.IP}}</code></td>
        <td>
          {{range .AddedPorts}}<div>+ Port <code>{{.Number}}/{{.Protocol}}</code> ({{valueOrDash .Service}} {{.Version}})</div>{{end}}
          {{range .RemovedPorts}}<div>- Port <code>{{.Number}}/{{.Protocol}}</code> ({{valueOrDash .Service}})</div>{{end}}
          {{range .ChangedPorts}}<div>~ Port <code>{{.Port}}/{{.Protocol}}</code>: {{.OldState}} &rarr; {{.NewState}} ({{.OldService}} {{.OldVersion}} &rarr; {{.NewService}} {{.NewVersion}})</div>{{end}}
          {{if .OSChanged}}<div>~ OS: {{valueOrDash .OldOS}} &rarr; {{valueOrDash .NewOS}}</div>{{end}}
          {{range .TLSNotes}}<div>~ TLS: {{.}}</div>{{end}}
        </td>
      </tr>
    {{end}}
    </tbody>
  </table>
  {{end}}
  {{end}}

  <h2>Host Inventory</h2>
  <table>
    <thead><tr><th>IP</th><th>Status</th><th>Hostnames</th><th>MAC</th><th>Vendor</th><th>OS</th><th>Open Ports</th></tr></thead>
    <tbody>
    {{range .Scan.Hosts}}{{if ne .Status "down"}}
      <tr>
        <td><code>{{.IP}}</code></td>
        <td><span class="badge ok">{{.Status}}</span></td>
        <td>{{valueOrDash (joinHostnames .)}}</td>
        <td>{{valueOrDash .MAC}}</td>
        <td>{{valueOrDash .Vendor}}</td>
        <td>{{valueOrDash .OS}}</td>
        <td>{{countOpen .Ports}}</td>
      </tr>
    {{end}}{{end}}
    </tbody>
  </table>

  <h2>Host Service &amp; Metadata Details</h2>
  {{range .Scan.Hosts}}{{if and (ne .Status "down") (gt (len .Ports) 0)}}
  <div class="host-box">
    <h3>{{.IP}} {{if joinHostnames .}}({{joinHostnames .}}){{end}}</h3>
    <table>
      <thead><tr><th>Port</th><th>State</th><th>Service</th><th>Product / Version</th><th>Banner / CPE</th></tr></thead>
      <tbody>
      {{range .Ports}}
        <tr>
          <td><code>{{.Number}}/{{.Protocol}}</code></td>
          <td><span class="badge {{if eq .State "open"}}ok{{else}}warn{{end}}">{{.State}}</span></td>
          <td>{{valueOrDash .Service}}</td>
          <td>{{valueOrDash .Product}} {{.Version}}</td>
          <td>{{if .Banner}}<code>{{singleLine .Banner}}</code>{{else if .CPEs}}<code>{{index .CPEs 0}}</code>{{else}}-{{end}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>

    {{if .TLS}}
    <h4>TLS Certificates</h4>
    <table>
      <thead><tr><th>Port</th><th>Protocol</th><th>Subject</th><th>Expires</th><th>Status</th></tr></thead>
      <tbody>
      {{range .TLS}}
        <tr>
          <td><code>{{.Port}}/tcp</code></td>
          <td>{{valueOrDash .Version}}</td>
          <td>{{if .Error}}{{.Error}}{{else}}{{valueOrDash .Subject}}{{end}}</td>
          <td>{{formatDate .NotAfter}} ({{.DaysRemaining}}d)</td>
          <td>{{if .Issues}}<span class="badge warn">{{join .Issues "; "}}</span>{{else if .Error}}<span class="badge bad">Error</span>{{else}}<span class="badge ok">OK</span>{{end}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{end}}

    {{if .HTTP}}
    <h4>HTTP Endpoints</h4>
    <table>
      <thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Server</th><th>Missing Security Headers</th></tr></thead>
      <tbody>
      {{range .HTTP}}
        <tr>
          <td><code>{{.URL}}</code></td>
          <td>{{.StatusCode}}</td>
          <td>{{valueOrDash .Title}}</td>
          <td>{{valueOrDash .Server}}</td>
          <td>{{valueOrDash (join .MissingSecurityHeaders ", ")}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    {{end}}
  </div>
  {{end}}{{end}}
</div>
</body>
</html>
`))

func renderHTMLScan(w io.Writer, res *model.ScanResult, diff *model.ScanDiff) error {
	data := struct {
		Scan *model.ScanResult
		Diff *model.ScanDiff
	}{
		Scan: res,
		Diff: diff,
	}
	return htmlScanTmpl.Execute(w, data)
}

func renderHTMLDiff(w io.Writer, diff *model.ScanDiff) error {
	synth := &model.ScanResult{
		ID:        diff.CurrentID,
		CreatedAt: diff.CurrentTime,
		Mode:      "diff",
		Profile:   "comparison",
		Targets:   diff.Targets,
		Hosts:     diff.AddedHosts,
	}
	synth.ComputeSummary()
	return renderHTMLScan(w, synth, diff)
}

func joinHostnames(h model.Host) string {
	var names []string
	for _, hn := range h.Hostnames {
		if hn.Name != "" {
			names = append(names, hn.Name)
		}
	}
	return strings.Join(names, ", ")
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func singleLine(s string, maxLen int) string {
	s = model.SanitizeText(s, true)
	if maxLen > 3 && len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}

func termSafe(s string) string {
	return model.SanitizeText(s, true)
}

func csvSafeCell(s string) string {
	clean := model.SanitizeText(s, true)
	if clean != "" {
		switch clean[0] {
		case '=', '+', '-', '@':
			return "'" + clean
		}
	}
	return clean
}

func csvSafeRow(cells []string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		out[i] = csvSafeCell(c)
	}
	return out
}

func countOpen(ports []model.Port) int {
	n := 0
	for _, p := range ports {
		if p.State == "open" {
			n++
		}
	}
	return n
}

func mdEscape(s string) string {
	s = model.SanitizeText(s, true)
	s = strings.ReplaceAll(s, "`", "'")
	s = strings.ReplaceAll(s, "|", "\\|")
	return s
}
