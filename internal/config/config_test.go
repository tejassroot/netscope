package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadUserConfig(t *testing.T) {
	// Explicit missing file should error.
	if _, err := LoadUserConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("expected error for missing explicit config path")
	}

	// Missing default path should return empty config without error.
	t.Setenv("NETSCOPE_CONFIG", filepath.Join(t.TempDir(), "nonexistent.json"))
	defCfg, err := LoadUserConfig("")
	if err != nil {
		t.Fatalf("unexpected error for missing default config: %v", err)
	}
	if defCfg.Mode != "" {
		t.Fatalf("expected empty Mode, got %q", defCfg.Mode)
	}

	// Valid JSON config file should parse cleanly.
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	content := `{"mode":"fast","profile":"quick","concurrency":150,"timing":"T3","excludes":["10.0.0.1"]}`
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadUserConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadUserConfig failed: %v", err)
	}
	if cfg.Mode != "fast" || cfg.Concurrency != 150 || cfg.Timing != "T3" || len(cfg.Excludes) != 1 {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
}
