// Package config holds build metadata, runtime defaults, and optional JSON config loading.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Build-time variables injected via -ldflags.
var (
	Version   = "0.1.0"
	Commit    = "local"
	BuildDate = "unknown"
)

// Standard system paths and defaults for Nmap and scanner limits.
const (
	DefaultNmapBinary      = "nmap"
	DefaultNmapServices    = "/usr/share/nmap/nmap-services"
	DefaultNmapMACPrefixes = "/usr/share/nmap/nmap-mac-prefixes"
	DefaultARPTablePath    = "/proc/net/arp"
	DefaultConcurrency     = 350
	MaxConcurrency         = 800
	DefaultProbeTimeout    = 700 * time.Millisecond
	DefaultScanTimeout     = 15 * time.Minute
	DefaultMaxExpandHosts  = 65536
)

// UserConfig represents optional persistent defaults loaded from config.json.
type UserConfig struct {
	Mode         string   `json:"mode,omitempty"`
	Profile      string   `json:"profile,omitempty"`
	Concurrency  int      `json:"concurrency,omitempty"`
	RateLimit    int      `json:"rate_limit,omitempty"`
	ProbeTimeout string   `json:"probe_timeout,omitempty"`
	ScanTimeout  string   `json:"scan_timeout,omitempty"`
	Timing       string   `json:"timing,omitempty"`
	Interface    string   `json:"interface,omitempty"`
	MaxHosts     int      `json:"max_hosts,omitempty"`
	HistoryDir   string   `json:"history_dir,omitempty"`
	Format       string   `json:"format,omitempty"`
	NoColor      *bool    `json:"no_color,omitempty"`
	NoDNS        *bool    `json:"no_dns,omitempty"`
	NoTLS        *bool    `json:"no_tls,omitempty"`
	NoHTTP       *bool    `json:"no_http,omitempty"`
	Excludes     []string `json:"excludes,omitempty"`
}

// DefaultHistoryDir resolves the default directory used to store scan snapshots.
func DefaultHistoryDir() string {
	if env := os.Getenv("NETSCOPE_HISTORY_DIR"); env != "" {
		return env
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		return filepath.Join(xdg, "netscope", "history")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".netscope", "history")
	}
	return filepath.Join(home, ".local", "share", "netscope", "history")
}

// DefaultConfigPath resolves the default user JSON config path.
func DefaultConfigPath() string {
	if env := os.Getenv("NETSCOPE_CONFIG"); env != "" {
		return env
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "netscope", "config.json")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".", ".netscope", "config.json")
	}
	return filepath.Join(home, ".config", "netscope", "config.json")
}

// LoadUserConfig reads JSON configuration from explicitPath, or from DefaultConfigPath
// if explicitPath is empty (returning an empty struct when the default file does not exist).
func LoadUserConfig(explicitPath string) (*UserConfig, error) {
	path := explicitPath
	required := true
	if path == "" {
		path = DefaultConfigPath()
		required = false
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return &UserConfig{}, nil
		}
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}

	var cfg UserConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %q: %w", path, err)
	}
	return &cfg, nil
}
