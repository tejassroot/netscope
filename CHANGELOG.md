# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] - 2026-12-09

### Added
- Hybrid, direct Nmap (`-oX -`), and pure-Go high-concurrency TCP scan engines (`--mode hybrid|nmap|fast`).
- LAN & subnet host discovery (`discover`) with `/proc/net/arp` integration, Nmap MAC OUI lookup (`nmap-mac-prefixes`), and reverse PTR DNS.
- Nmap `nmap-services` parser for `--top-ports` and service name lookup with embedded fallback.
- Concurrent X.509 TLS certificate inspection and HTTP metadata/security-header enrichment with automatic TLS upgrade probing.
- Persistent JSON scan snapshot history (`history list|show|delete|path`) and structured diff engine (`diff`, `--diff`, `--diff-against`).
- Nmap XML import (`import`) with optional live TLS/HTTP probing.
- Multi-format report exporters (`terminal`, `json`, `csv`, `md`, `html`).
- Persistent JSON user config (`--config` / `~/.config/netscope/config.json`), `--exclude-file`, `--timing`, `--interface`, `--max-hosts`, and shell completions (`bash`, `zsh`, `fish`).
- Multi-stage `Dockerfile`, MIT license, and GitHub Actions CI & Release workflows.
