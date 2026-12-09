// Package cli implements command parsing and subcommand dispatch for netscope.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tejassroot/netscope/internal/config"
	"github.com/tejassroot/netscope/internal/engine"
	"github.com/tejassroot/netscope/internal/history"
	"github.com/tejassroot/netscope/internal/model"
	"github.com/tejassroot/netscope/internal/nmap"
	"github.com/tejassroot/netscope/internal/report"
	"github.com/tejassroot/netscope/internal/target"
)

// Run executes the netscope CLI with args (excluding argv[0]) and returns an exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}

	sub := args[0]
	rest := args[1:]

	switch sub {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "version", "--version", "-V":
		if hasHelpArg(rest) {
			fmt.Fprintln(stdout, "usage: netscope version")
			return 0
		}
		return cmdVersion(stdout)
	case "doctor":
		if hasHelpArg(rest) {
			fmt.Fprintln(stdout, "usage: netscope doctor")
			return 0
		}
		return cmdDoctor(stdout)
	case "completion":
		if hasHelpArg(rest) {
			fmt.Fprintln(stdout, "usage: netscope completion <bash|zsh|fish>")
			return 0
		}
		return cmdCompletion(rest, stdout, stderr)
	case "scan":
		return cmdScan(rest, false, stdout, stderr)
	case "discover":
		return cmdScan(rest, true, stdout, stderr)
	case "import":
		return cmdImport(rest, stdout, stderr)
	case "diff":
		return cmdDiff(rest, stdout, stderr)
	case "history":
		return cmdHistory(rest, stdout, stderr)
	default:
		// Convenience shorthand: if user runs `netscope 192.168.1.0/24 ...` without subcommand, treat as `scan`.
		if !strings.HasPrefix(sub, "-") {
			return cmdScan(args, false, stdout, stderr)
		}
		fmt.Fprintf(stderr, "error: unknown command %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func cmdVersion(stdout io.Writer) int {
	caps := nmap.DetectCapabilities(config.DefaultNmapBinary)
	fmt.Fprintf(stdout, "netscope %s (commit=%s, built=%s, %s)\n",
		config.Version, config.Commit, config.BuildDate, runtime.Version())
	if caps.Available {
		fmt.Fprintf(stdout, "nmap: %s (%s)\n", caps.Version, caps.BinaryPath)
	} else {
		fmt.Fprintln(stdout, "nmap: not installed (pure-Go fast mode available)")
	}
	return 0
}

func cmdDoctor(stdout io.Writer) int {
	eng := engine.New()
	histDir := config.DefaultHistoryDir()
	cfgPath := config.DefaultConfigPath()
	cfgStatus := "not configured (optional)"
	if _, err := os.Stat(cfgPath); err == nil {
		cfgStatus = "found"
	}

	fmt.Fprintln(stdout, "NETSCOPE ENVIRONMENT CHECK")
	fmt.Fprintf(stdout, "  Go Runtime:        %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Fprintf(stdout, "  Privileges (UID):  %d (root=%v)\n", os.Geteuid(), eng.NmapCaps.IsRoot)
	if eng.NmapCaps.Available {
		fmt.Fprintf(stdout, "  Nmap Binary:       OK (%s -> %s)\n", eng.NmapCaps.BinaryPath, eng.NmapCaps.Version)
	} else {
		fmt.Fprintln(stdout, "  Nmap Binary:       MISSING (only pure-Go fast mode available)")
	}
	fmt.Fprintf(stdout, "  Services DB:       %d entries (%s)\n", eng.SvcDB.Count(), config.DefaultNmapServices)
	fmt.Fprintf(stdout, "  MAC OUI DB:        %d entries (%s)\n", eng.OUIDB.Count(), config.DefaultNmapMACPrefixes)
	if _, err := os.Stat(config.DefaultARPTablePath); err == nil {
		fmt.Fprintf(stdout, "  ARP Table:         accessible (%s)\n", config.DefaultARPTablePath)
	} else {
		fmt.Fprintf(stdout, "  ARP Table:         unavailable (%v)\n", err)
	}
	fmt.Fprintf(stdout, "  Config File:       %s (%s)\n", cfgPath, cfgStatus)
	fmt.Fprintf(stdout, "  History Directory: %s\n", histDir)
	return 0
}

type scanCLIOpts struct {
	mode        string
	profile     string
	portSpec    string
	topPorts    int
	excludeStr  string
	excludeFile string
	targetsFile string
	concurrency int
	rateLimit   int
	probeTO     time.Duration
	scanTO      time.Duration
	timing      string
	iface       string
	maxHosts    int
	udp         bool
	osDetect    bool
	scripts     string
	noTLS       bool
	noHTTP      bool
	noDNS       bool
	skipPing    bool
	openOnly    bool
	noHistory   bool
	diffLast    bool
	diffAgainst string
	formatsRaw  string
	outPath     string
	outDir      string
	historyDir  string
	configPath  string
	noColor     bool
	quiet       bool
	verbose     bool
}

func cmdScan(args []string, discoveryOnly bool, stdout, stderr io.Writer) int {
	cmdName := "scan"
	if discoveryOnly {
		cmdName = "discover"
	}
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(stderr)

	defaultProfile := "standard"
	if discoveryOnly {
		defaultProfile = "discovery"
	}

	opts := scanCLIOpts{
		mode:        "hybrid",
		profile:     defaultProfile,
		concurrency: config.DefaultConcurrency,
		probeTO:     config.DefaultProbeTimeout,
		scanTO:      config.DefaultScanTimeout,
		maxHosts:    config.DefaultMaxExpandHosts,
		formatsRaw:  "terminal",
		historyDir:  config.DefaultHistoryDir(),
		noColor:     os.Getenv("NO_COLOR") != "",
	}

	fs.StringVar(&opts.mode, "mode", opts.mode, "Scan engine: hybrid, nmap, fast")
	fs.StringVar(&opts.profile, "profile", opts.profile, "Scan profile: discovery, quick, standard, deep, full")
	fs.StringVar(&opts.portSpec, "ports", "", "Port spec (e.g. 22,80,443 or 1-1024 or top100)")
	fs.StringVar(&opts.portSpec, "p", "", "Port spec (shorthand)")
	fs.IntVar(&opts.topPorts, "top-ports", 0, "Scan top N TCP ports from nmap-services")
	fs.StringVar(&opts.excludeStr, "exclude", "", "Comma-separated IPs/CIDRs/hostnames to exclude")
	fs.StringVar(&opts.excludeFile, "exclude-file", "", "Read targets/CIDRs to exclude from file")
	fs.StringVar(&opts.excludeFile, "excludefile", "", "Read targets/CIDRs to exclude from file (Nmap shorthand)")
	fs.StringVar(&opts.targetsFile, "targets-file", "", "Read newline-separated targets from file")
	fs.StringVar(&opts.targetsFile, "iL", "", "Read targets from file (Nmap shorthand)")
	fs.IntVar(&opts.concurrency, "concurrency", opts.concurrency, "Concurrent probe workers")
	fs.IntVar(&opts.concurrency, "c", opts.concurrency, "Concurrent probe workers (shorthand)")
	fs.IntVar(&opts.rateLimit, "rate", 0, "Probe rate limit per second (0 = unlimited)")
	fs.DurationVar(&opts.probeTO, "timeout", opts.probeTO, "Per-probe dial timeout")
	fs.DurationVar(&opts.scanTO, "scan-timeout", opts.scanTO, "Overall scan timeout")
	fs.StringVar(&opts.timing, "timing", "", "Nmap timing template (T0-T5)")
	fs.StringVar(&opts.iface, "interface", "", "Network interface for Nmap (-e)")
	fs.StringVar(&opts.iface, "e", "", "Network interface for Nmap (shorthand)")
	fs.IntVar(&opts.maxHosts, "max-hosts", opts.maxHosts, "Maximum expanded hosts per target spec")
	fs.BoolVar(&opts.udp, "udp", false, "Include Nmap UDP top-ports scan (requires root)")
	fs.BoolVar(&opts.osDetect, "os", false, "Enable Nmap OS fingerprinting (-O, requires root)")
	fs.StringVar(&opts.scripts, "scripts", "", "Nmap NSE scripts (e.g. default,ssl-cert,http-title)")
	fs.BoolVar(&opts.noTLS, "no-tls", false, "Skip TLS certificate inspection")
	fs.BoolVar(&opts.noHTTP, "no-http", false, "Skip HTTP metadata inspection")
	fs.BoolVar(&opts.noDNS, "no-dns", false, "Skip reverse DNS lookups")
	fs.BoolVar(&opts.skipPing, "Pn", false, "Treat all hosts as online (skip ping in Nmap)")
	fs.BoolVar(&opts.openOnly, "open", false, "Only report open ports in Nmap output")
	fs.BoolVar(&opts.noHistory, "no-history", false, "Do not persist snapshot to history")
	fs.BoolVar(&opts.diffLast, "diff", false, "Diff against previous scan for same target")
	fs.StringVar(&opts.diffAgainst, "diff-against", "", "Diff against specific scan ID or JSON/XML file")
	fs.StringVar(&opts.formatsRaw, "format", opts.formatsRaw, "Output format(s): terminal,json,csv,md,html")
	fs.StringVar(&opts.formatsRaw, "f", opts.formatsRaw, "Output format(s) (shorthand)")
	fs.StringVar(&opts.outPath, "out", "", "Output file path (or base name for multiple formats)")
	fs.StringVar(&opts.outPath, "o", "", "Output file path (shorthand)")
	fs.StringVar(&opts.outDir, "out-dir", "", "Output directory for auto-named reports")
	fs.StringVar(&opts.historyDir, "history-dir", opts.historyDir, "Directory for scan history snapshots")
	fs.StringVar(&opts.configPath, "config", "", "Path to JSON config file")
	fs.BoolVar(&opts.noColor, "no-color", opts.noColor, "Disable ANSI colors")
	fs.BoolVar(&opts.quiet, "quiet", false, "Suppress informational status messages on stderr")
	fs.BoolVar(&opts.quiet, "q", false, "Suppress informational status messages (shorthand)")
	fs.BoolVar(&opts.verbose, "verbose", false, "Show execution progress")
	fs.BoolVar(&opts.verbose, "v", false, "Show execution progress (shorthand)")

	boolFlags := boolFlagNames(fs)
	ordered := reorderFlagsBeforeArgs(args, boolFlags)
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	userCfg, err := config.LoadUserConfig(opts.configPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if err := applyUserConfig(&opts, userCfg, setFlags); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if discoveryOnly {
		opts.profile = "discovery"
	}

	formats, err := report.NormalizeFormats(opts.formatsRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	targets := append([]string(nil), fs.Args()...)
	if opts.targetsFile != "" {
		fileTargets, err := target.LoadTargetFile(opts.targetsFile)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		targets = append(targets, fileTargets...)
	}
	if len(targets) == 0 {
		fmt.Fprintf(stderr, "error: at least one target or -iL file is required\n")
		fs.Usage()
		return 2
	}

	excludes := append([]string(nil), userCfg.Excludes...)
	if opts.excludeStr != "" {
		excludes = append(excludes, strings.Split(opts.excludeStr, ",")...)
	}
	if opts.excludeFile != "" {
		fileExcludes, err := target.LoadTargetFile(opts.excludeFile)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		excludes = append(excludes, fileExcludes...)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if opts.scanTO > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.scanTO)
		defer cancel()
	}

	eng := engine.New()
	res, err := eng.Run(ctx, engine.ScanRequest{
		Targets:      targets,
		Excludes:     excludes,
		Mode:         opts.mode,
		Profile:      opts.profile,
		PortSpec:     opts.portSpec,
		TopPorts:     opts.topPorts,
		Concurrency:  opts.concurrency,
		RateLimit:    opts.rateLimit,
		ProbeTimeout: opts.probeTO,
		UDP:          opts.udp,
		OSDetection:  opts.osDetect,
		Scripts:      opts.scripts,
		Timing:       opts.timing,
		Interface:    opts.iface,
		MaxHosts:     opts.maxHosts,
		NoTLS:        opts.noTLS,
		NoHTTP:       opts.noHTTP,
		NoDNS:        opts.noDNS,
		SkipPing:     opts.skipPing,
		OpenOnly:     opts.openOnly,
		Progress:     !opts.quiet,
		Verbose:      opts.verbose && !opts.quiet,
		Logf: func(format string, a ...any) {
			fmt.Fprintf(stderr, "[netscope] "+format+"\n", a...)
		},
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	store := history.NewStore(opts.historyDir)
	diffRes := applyDiffForScan(store, eng, res, opts.diffAgainst, opts.diffLast, stderr, opts.quiet)

	if !opts.noHistory {
		if savedPath, err := store.Save(res); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("failed to save scan history: %v", err))
		} else if opts.verbose && !opts.quiet {
			fmt.Fprintf(stderr, "[netscope] Saved snapshot: %s\n", savedPath)
		}
	}

	written, err := report.WriteReports(res, diffRes, formats, opts.outPath, opts.outDir, opts.noColor, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !opts.quiet {
		for _, p := range written {
			fmt.Fprintf(stderr, "[netscope] Wrote report: %s\n", p)
		}
	}
	return 0
}

func applyUserConfig(opts *scanCLIOpts, cfg *config.UserConfig, set map[string]bool) error {
	if cfg == nil {
		return nil
	}
	if !set["mode"] && cfg.Mode != "" {
		opts.mode = cfg.Mode
	}
	if !set["profile"] && cfg.Profile != "" {
		opts.profile = cfg.Profile
	}
	if !set["concurrency"] && !set["c"] && cfg.Concurrency > 0 {
		opts.concurrency = cfg.Concurrency
	}
	if !set["rate"] && cfg.RateLimit > 0 {
		opts.rateLimit = cfg.RateLimit
	}
	if !set["timeout"] && cfg.ProbeTimeout != "" {
		d, err := time.ParseDuration(cfg.ProbeTimeout)
		if err != nil {
			return fmt.Errorf("invalid config probe_timeout %q: %w", cfg.ProbeTimeout, err)
		}
		opts.probeTO = d
	}
	if !set["scan-timeout"] && cfg.ScanTimeout != "" {
		d, err := time.ParseDuration(cfg.ScanTimeout)
		if err != nil {
			return fmt.Errorf("invalid config scan_timeout %q: %w", cfg.ScanTimeout, err)
		}
		opts.scanTO = d
	}
	if !set["timing"] && cfg.Timing != "" {
		opts.timing = cfg.Timing
	}
	if !set["interface"] && !set["e"] && cfg.Interface != "" {
		opts.iface = cfg.Interface
	}
	if !set["max-hosts"] && cfg.MaxHosts > 0 {
		opts.maxHosts = cfg.MaxHosts
	}
	if !set["history-dir"] && cfg.HistoryDir != "" {
		opts.historyDir = cfg.HistoryDir
	}
	if !set["format"] && !set["f"] && cfg.Format != "" {
		opts.formatsRaw = cfg.Format
	}
	if !set["no-color"] && cfg.NoColor != nil {
		opts.noColor = *cfg.NoColor
	}
	if !set["no-dns"] && cfg.NoDNS != nil {
		opts.noDNS = *cfg.NoDNS
	}
	if !set["no-tls"] && cfg.NoTLS != nil {
		opts.noTLS = *cfg.NoTLS
	}
	if !set["no-http"] && cfg.NoHTTP != nil {
		opts.noHTTP = *cfg.NoHTTP
	}
	return nil
}

func applyDiffForScan(
	store *history.Store,
	eng *engine.Engine,
	res *model.ScanResult,
	diffAgainst string,
	diffLast bool,
	stderr io.Writer,
	quiet bool,
) *model.ScanDiff {
	if diffAgainst != "" {
		base, err := store.Load(diffAgainst, eng.OUIDB)
		if err != nil {
			if !quiet {
				fmt.Fprintf(stderr, "warning: could not load baseline %q for diff: %v\n", diffAgainst, err)
			}
			return nil
		}
		return history.Diff(base, res)
	}
	if diffLast {
		entry, err := store.FindLatestForTargets(res.Targets, res.ID)
		if err == nil && entry != nil {
			base, err := store.Load(entry.Path, eng.OUIDB)
			if err == nil {
				return history.Diff(base, res)
			}
		} else {
			res.Warnings = append(res.Warnings, "no previous scan snapshot found for --diff")
		}
	}
	return nil
}

func cmdImport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		probeLive   bool
		concurrency int
		probeTO     time.Duration
		noHistory   bool
		diffLast    bool
		diffAgainst string
		formatsRaw  string
		outPath     string
		outDir      string
		historyDir  string
		noColor     bool
		quiet       bool
	)

	fs.BoolVar(&probeLive, "probe", false, "Run live TLS/HTTP metadata probes against imported open ports")
	fs.IntVar(&concurrency, "concurrency", 64, "Probe concurrency when --probe is set")
	fs.DurationVar(&probeTO, "timeout", 2500*time.Millisecond, "Probe timeout when --probe is set")
	fs.BoolVar(&noHistory, "no-history", false, "Do not save imported scan to history")
	fs.BoolVar(&diffLast, "diff", false, "Diff against previous snapshot")
	fs.StringVar(&diffAgainst, "diff-against", "", "Diff against specific scan ID or file")
	fs.StringVar(&formatsRaw, "format", "terminal", "Output format(s): terminal,json,csv,md,html")
	fs.StringVar(&formatsRaw, "f", "terminal", "Output format(s) (shorthand)")
	fs.StringVar(&outPath, "out", "", "Output file path")
	fs.StringVar(&outPath, "o", "", "Output file path (shorthand)")
	fs.StringVar(&outDir, "out-dir", "", "Output directory")
	fs.StringVar(&historyDir, "history-dir", config.DefaultHistoryDir(), "History directory")
	fs.BoolVar(&noColor, "no-color", os.Getenv("NO_COLOR") != "", "Disable ANSI colors")
	fs.BoolVar(&quiet, "quiet", false, "Suppress informational messages on stderr")
	fs.BoolVar(&quiet, "q", false, "Suppress informational messages (shorthand)")

	ordered := reorderFlagsBeforeArgs(args, boolFlagNames(fs))
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	applyBasicUserConfig(fs, &historyDir, &noColor)
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "error: import requires exactly one Nmap XML file path")
		return 2
	}

	formats, err := report.NormalizeFormats(formatsRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	eng := engine.New()
	res, err := nmap.ParseXMLFile(fs.Arg(0), eng.OUIDB)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if len(res.Targets) == 0 {
		for _, h := range res.Hosts {
			if h.IP != "" {
				res.Targets = append(res.Targets, h.IP)
			}
		}
	}
	res.ID = history.GenerateID(res.Targets, res.CreatedAt)
	if res.Profile == "" {
		res.Profile = "imported-xml"
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	eng.EnrichImported(ctx, res, probeLive, concurrency, probeTO)

	store := history.NewStore(historyDir)
	diffRes := applyDiffForScan(store, eng, res, diffAgainst, diffLast, stderr, quiet)

	if !noHistory {
		if _, err := store.Save(res); err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("failed to save history: %v", err))
		}
	}

	written, err := report.WriteReports(res, diffRes, formats, outPath, outDir, noColor, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if !quiet {
		for _, p := range written {
			fmt.Fprintf(stderr, "[netscope] Wrote report: %s\n", p)
		}
	}
	return 0
}

func cmdDiff(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		format     string
		outPath    string
		historyDir string
		noColor    bool
	)
	fs.StringVar(&format, "format", "terminal", "Output format: terminal,json,csv,md,html")
	fs.StringVar(&format, "f", "terminal", "Output format (shorthand)")
	fs.StringVar(&outPath, "out", "", "Output file path")
	fs.StringVar(&outPath, "o", "", "Output file path (shorthand)")
	fs.StringVar(&historyDir, "history-dir", config.DefaultHistoryDir(), "History directory")
	fs.BoolVar(&noColor, "no-color", os.Getenv("NO_COLOR") != "", "Disable ANSI colors")

	ordered := reorderFlagsBeforeArgs(args, boolFlagNames(fs))
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	applyBasicUserConfig(fs, &historyDir, &noColor)
	if fs.NArg() != 2 {
		fmt.Fprintln(stderr, "error: diff requires <baseline> and <current> (scan ID, 'latest', JSON file, or Nmap XML file)")
		return 2
	}

	formats, err := report.NormalizeFormats(format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	eng := engine.New()
	store := history.NewStore(historyDir)
	base, err := store.Load(fs.Arg(0), eng.OUIDB)
	if err != nil {
		fmt.Fprintf(stderr, "error loading baseline: %v\n", err)
		return 1
	}
	curr, err := store.Load(fs.Arg(1), eng.OUIDB)
	if err != nil {
		fmt.Fprintf(stderr, "error loading current: %v\n", err)
		return 1
	}

	diff := history.Diff(base, curr)

	if outPath != "" {
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		defer f.Close()
		if err := report.RenderDiff(f, diff, formats[0], true); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stderr, "[netscope] Wrote diff report: %s\n", outPath)
		return 0
	}

	if err := report.RenderDiff(stdout, diff, formats[0], noColor); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func cmdHistory(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		historyDir string
		format     string
		noColor    bool
	)
	fs.StringVar(&historyDir, "history-dir", config.DefaultHistoryDir(), "History directory")
	fs.StringVar(&format, "format", "terminal", "Output format for 'show': terminal,json,csv,md,html")
	fs.StringVar(&format, "f", "terminal", "Output format (shorthand)")
	fs.BoolVar(&noColor, "no-color", os.Getenv("NO_COLOR") != "", "Disable ANSI colors")

	ordered := reorderFlagsBeforeArgs(args, boolFlagNames(fs))
	if err := fs.Parse(ordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	applyBasicUserConfig(fs, &historyDir, &noColor)
	pos := fs.Args()
	action := "list"
	if len(pos) > 0 {
		action = pos[0]
	}

	store := history.NewStore(historyDir)
	eng := engine.New()

	switch action {
	case "path":
		fmt.Fprintln(stdout, store.Dir)
		return 0
	case "list":
		entries, err := store.List()
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		if len(entries) == 0 {
			fmt.Fprintf(stdout, "No scans stored in %s\n", store.Dir)
			return 0
		}
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tTIMESTAMP\tMODE\tPROFILE\tHOSTS UP\tOPEN PORTS\tTARGETS")
		for _, e := range entries {
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n",
				e.ID, e.CreatedAt.Format(time.RFC3339), e.Mode, e.Profile,
				e.HostsUp, e.OpenPorts, strings.Join(e.Targets, ","))
		}
		_ = tw.Flush()
		return 0
	case "show":
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "error: history show requires <scan-id|latest>")
			return 2
		}
		res, err := store.Load(pos[1], eng.OUIDB)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		formats, err := report.NormalizeFormats(format)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
		if err := report.RenderScan(stdout, res, nil, formats[0], noColor); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	case "delete", "rm":
		if len(pos) < 2 {
			fmt.Fprintln(stderr, "error: history delete requires <scan-id>")
			return 2
		}
		deletedID, err := store.Delete(pos[1])
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "Deleted snapshot %s\n", deletedID)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown history action %q (valid: list, show, delete, path)\n", action)
		return 2
	}
}

func boolFlagNames(fs *flag.FlagSet) map[string]bool {
	res := map[string]bool{
		"h":    true,
		"help": true,
	}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			res[f.Name] = true
		}
	})
	return res
}

func hasHelpArg(args []string) bool {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			return true
		}
	}
	return false
}

func applyBasicUserConfig(fs *flag.FlagSet, historyDir *string, noColor *bool) {
	cfg, err := config.LoadUserConfig("")
	if err != nil || cfg == nil {
		return
	}
	set := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		set[f.Name] = true
	})
	if !set["history-dir"] && cfg.HistoryDir != "" {
		*historyDir = cfg.HistoryDir
	}
	if !set["no-color"] && cfg.NoColor != nil {
		*noColor = *cfg.NoColor
	}
}

// reorderFlagsBeforeArgs moves flags placed after positional args before them so
// standard Go flag parsing supports both `scan -p 80 127.0.0.1` and `scan 127.0.0.1 -p 80`.
func reorderFlagsBeforeArgs(args []string, boolFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `netscope - High-concurrency Nmap-powered Go network scanner

USAGE:
  netscope <command> [flags] [targets...]

COMMANDS:
  scan        Scan CIDR ranges, IPs, or hostnames (hybrid, nmap, or pure-Go fast mode)
  discover    LAN/subnet host discovery (ARP/ICMP/TCP probes + MAC vendor + PTR DNS)
  import      Import an existing Nmap XML file, optionally probe TLS/HTTP, diff, and report
  diff        Compare two scans (by history ID, 'latest', JSON file, or Nmap XML file)
  history     Manage saved scan snapshots (list, show, delete, path)
  completion  Generate shell completions (bash, zsh, fish)
  doctor      Verify Nmap binary, services/OUI databases, privileges, and environment
  version     Show build and Nmap version information

EXAMPLES:
  netscope discover 192.168.1.0/24
  netscope scan --mode hybrid --profile quick 192.168.1.0/24
  netscope scan --mode fast -p 22,80,443,8080 -c 300 10.0.0.0/24 --format terminal,json,html --out-dir ./reports
  netscope scan --mode nmap --profile deep --timing T4 --diff 127.0.0.1
  netscope import scan.xml --probe --format html -o report.html
  netscope diff latest scan.xml --format md
  netscope completion bash > /etc/bash_completion.d/netscope

Run "netscope <command> --help" for command-specific flags.`)
}
