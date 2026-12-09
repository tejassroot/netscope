package nmap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/oui"
)

var (
	validScriptRe    = regexp.MustCompile(`^[A-Za-z0-9,._*/-]+$`)
	validInterfaceRe = regexp.MustCompile(`^[A-Za-z0-9._:-]+$`)
)

// Capabilities describes local Nmap availability and runtime privileges.
type Capabilities struct {
	Available  bool
	BinaryPath string
	Version    string
	IsRoot     bool
}

// Options configures a single Nmap execution.
type Options struct {
	Targets     []string
	Excludes    []string
	Profile     string
	PortSpec    string
	TopPorts    int
	UDP         bool
	OSDetection bool
	Scripts     string
	Timing      string // "", "0"-"5", or "T0"-"T5"
	Interface   string
	MinRate     int
	NoDNS       bool
	SkipPing    bool
	OpenOnly    bool
}

// DetectCapabilities inspects whether nmap is installed and whether the
// current process has root privileges for raw-socket/SYN/ARP/OS scans.
func DetectCapabilities(binary string) Capabilities {
	if binary == "" {
		binary = "nmap"
	}
	caps := Capabilities{
		IsRoot: os.Geteuid() == 0,
	}
	path, err := exec.LookPath(binary)
	if err != nil {
		return caps
	}
	caps.Available = true
	caps.BinaryPath = path

	out, err := exec.Command(path, "--version").Output()
	if err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if strings.Contains(line, "Nmap version") {
				caps.Version = strings.TrimSpace(line)
				break
			}
		}
	}
	return caps
}

// BuildArgs validates options and produces safe CLI arguments for nmap -oX -.
func BuildArgs(opts Options, isRoot bool) ([]string, []string, error) {
	if len(opts.Targets) == 0 {
		return nil, nil, errors.New("nmap requires at least one target")
	}

	var args []string
	var warnings []string

	profile := strings.ToLower(strings.TrimSpace(opts.Profile))
	if profile == "" {
		profile = "standard"
	}

	timingFlag := "-T4"
	hasExplicitTiming := strings.TrimSpace(opts.Timing) != ""
	if hasExplicitTiming {
		parsed, err := parseTimingFlag(opts.Timing)
		if err != nil {
			return nil, nil, err
		}
		timingFlag = parsed
	}

	switch profile {
	case "discovery":
		args = append(args, "-sn")
		if hasExplicitTiming {
			args = append(args, timingFlag)
		}
	case "quick":
		args = append(args, scanTypeFlag(isRoot), timingFlag, "--open")
		if opts.PortSpec == "" && opts.TopPorts == 0 {
			args = append(args, "--top-ports", "100")
		}
	case "standard":
		args = append(args, scanTypeFlag(isRoot), "-sV", "--version-intensity", "5", timingFlag)
		if opts.PortSpec == "" && opts.TopPorts == 0 {
			args = append(args, "--top-ports", "1000")
		}
	case "deep":
		args = append(args, scanTypeFlag(isRoot), "-sV", "-sC", timingFlag)
		if opts.PortSpec == "" && opts.TopPorts == 0 {
			args = append(args, "--top-ports", "1000")
		}
	case "full":
		args = append(args, scanTypeFlag(isRoot), "-sV", timingFlag)
		if opts.PortSpec == "" && opts.TopPorts == 0 {
			args = append(args, "-p-")
		}
	default:
		return nil, nil, fmt.Errorf("unknown scan profile %q", opts.Profile)
	}

	if profile != "discovery" {
		if opts.PortSpec != "" {
			args = append(args, "-p", opts.PortSpec)
		} else if opts.TopPorts > 0 {
			args = append(args, "--top-ports", strconv.Itoa(opts.TopPorts))
		}
	}

	if opts.UDP && profile != "discovery" {
		if isRoot {
			args = append(args, "-sU")
		} else {
			warnings = append(warnings, "UDP scanning (-sU) requires root privileges; skipping UDP probes")
		}
	}

	if opts.OSDetection && profile != "discovery" {
		if isRoot {
			args = append(args, "-O", "--osscan-limit")
		} else {
			warnings = append(warnings, "OS fingerprinting (-O) requires root privileges; skipping -O")
		}
	}

	if opts.Scripts != "" {
		if !validScriptRe.MatchString(opts.Scripts) || strings.HasPrefix(opts.Scripts, "-") {
			return nil, nil, fmt.Errorf("invalid NSE script specification %q", opts.Scripts)
		}
		args = append(args, "--script="+opts.Scripts)
	}

	if opts.Interface != "" {
		if !validInterfaceRe.MatchString(opts.Interface) || strings.HasPrefix(opts.Interface, "-") {
			return nil, nil, fmt.Errorf("invalid network interface %q", opts.Interface)
		}
		args = append(args, "-e", opts.Interface)
	}

	if opts.MinRate > 0 {
		args = append(args, "--min-rate", strconv.Itoa(opts.MinRate))
	}
	if opts.NoDNS {
		args = append(args, "-n")
	}
	if opts.SkipPing && profile != "discovery" {
		args = append(args, "-Pn")
	}
	if opts.OpenOnly && profile != "discovery" && profile != "quick" {
		args = append(args, "--open")
	}

	if len(opts.Excludes) > 0 {
		args = append(args, "--exclude", strings.Join(opts.Excludes, ","))
	}

	args = append(args, "-oX", "-")
	args = append(args, opts.Targets...)
	return args, warnings, nil
}

func scanTypeFlag(isRoot bool) string {
	if isRoot {
		return "-sS"
	}
	return "-sT"
}

func parseTimingFlag(raw string) (string, error) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "T")
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 5 {
		return "", fmt.Errorf("invalid timing template %q (valid: T0-T5 or 0-5)", raw)
	}
	return fmt.Sprintf("-T%d", n), nil
}

// Run executes Nmap with the given options and streams its XML stdout into ParseXML.
func Run(ctx context.Context, binary string, opts Options, ouiDB *oui.DB) (*model.ScanResult, []string, error) {
	caps := DetectCapabilities(binary)
	if !caps.Available {
		return nil, nil, fmt.Errorf("nmap binary %q not found in PATH", binary)
	}

	args, warnings, err := BuildArgs(opts, caps.IsRoot)
	if err != nil {
		return nil, warnings, err
	}

	cmd := exec.CommandContext(ctx, caps.BinaryPath, args...)
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, warnings, fmt.Errorf("open nmap stdout pipe: %w", err)
	}
	var stderr limitedBuffer
	stderr.limit = 1 << 20
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, warnings, fmt.Errorf("start nmap: %w", err)
	}

	res, parseErr := ParseXML(stdoutPipe, ouiDB)
	// Drain any trailing bytes so Wait never deadlocks on a full pipe if ParseXML stopped early.
	_, _ = io.Copy(io.Discard, stdoutPipe)

	waitErr := cmd.Wait()
	if waitErr != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg != "" {
			return nil, warnings, fmt.Errorf("nmap execution failed: %w: %s", waitErr, errMsg)
		}
		return nil, warnings, fmt.Errorf("nmap execution failed: %w", waitErr)
	}

	if errText := strings.TrimSpace(stderr.String()); errText != "" {
		for _, line := range strings.Split(errText, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				warnings = append(warnings, "nmap: "+line)
			}
		}
	}

	if parseErr != nil {
		return nil, warnings, parseErr
	}
	if res.NmapVersion == "" && caps.Version != "" {
		res.NmapVersion = caps.Version
	}
	return res, warnings, nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.limit {
		remain := l.limit - l.buf.Len()
		if len(p) <= remain {
			l.buf.Write(p)
		} else {
			l.buf.Write(p[:remain])
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}
