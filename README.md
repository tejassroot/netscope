# netscope

[![CI](https://github.com/tejassroot/netscope/actions/workflows/ci.yml/badge.svg)](https://github.com/tejassroot/netscope/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A zero-dependency Go CLI network scanner powered by **Nmap** and high-concurrency Go worker pools.

`netscope` pairs Nmap's fingerprinting accuracy and databases (`nmap-services`, `nmap-mac-prefixes`, DTD XML schema) with fast concurrent CIDR sweeps, TLS certificate auditing, HTTP metadata inspection, persistent scan history diffing, and multi-format reporting (`terminal`, `json`, `csv`, `md`, `html`).

## Features

- **Three Scanning Engines (`--mode`)**
  - `hybrid` (default): Phase 1 runs a high-concurrency Go TCP sweep across targets to locate live hosts and open ports rapidly; Phase 2 executes targeted Nmap `-sV` (plus optional `-sC`/`-O`/NSE) strictly on live hosts and discovered open ports. Automatically falls back to `fast` if `nmap` is missing.
  - `nmap`: Direct Nmap orchestration via `os/exec` with structured `-oX -` XML parsing aligned to `nmap.dtd` (`discovery`, `quick`, `standard`, `deep`, `full`, `-sU`, `-O`, `--timing`, `--interface`, `--script`).
  - `fast`: Pure-Go asynchronous TCP connect scanner with protocol-aware banner grabbing (SSH, HTTP, FTP, SMTP, POP3, IMAP, VNC), backed by `/usr/share/nmap/nmap-services` (with embedded fallback).
- **LAN & Host Discovery (`discover`)**
  - Nmap `-sn` ARP/ICMP/TCP discovery or pure-Go ARP cache (`/proc/net/arp`) + concurrent TCP reachability probing, MAC vendor OUI lookup (`/usr/share/nmap/nmap-mac-prefixes`), and reverse PTR DNS.
- **TLS & HTTP Enrichment**
  - Concurrent X.509 certificate inspection (TLS version, cipher suite, subject/issuer, SANs, expiry countdown, self-signed/expired/hostname-mismatch/deprecated-TLS flags, SHA-256 fingerprint).
  - HTTP metadata inspection (status code, `<title>`, `Server`, `X-Powered-By`, redirects, and missing security headers such as `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`) with automatic TLS upgrade detection on non-standard HTTPS ports.
- **Scan History & Diffing (`history`, `diff`, `--diff`)**
  - Persists timestamped JSON snapshots (`~/.local/share/netscope/history` by default or `--history-dir`).
  - Compares scans by ID, `latest`, JSON file, or raw Nmap XML file to highlight added/removed hosts, newly opened/closed ports, service/version drift, OS changes, and TLS certificate changes.
- **Multi-Format Reporting (`--format`)**
  - `terminal` (ANSI tables), `json`, `csv`, `md`, and self-contained `html` (auto-escaped via `html/template`).
- **Configuration, Completions & Safety Controls**
  - Optional JSON config file (`~/.config/netscope/config.json` or `--config`), `--exclude` / `--exclude-file`, `-iL` target lists, configurable `--max-hosts` cap (`65536` default), `--rate`, `--quiet`, and shell completions (`bash`, `zsh`, `fish`).

## Installation

### From Source (`go install`)

```bash
go install github.com/tejassroot/netscope/cmd/netscope@latest
```

### Build Locally

```bash
git clone https://github.com/tejassroot/netscope.git
cd netscope
make build
# Static binary written to ./bin/netscope

# Optional system-wide install:
sudo make install
```

### Docker

```bash
docker build -t netscope .
docker run --rm --net=host netscope discover 192.168.1.0/24
```

## Quick Start

```bash
# Check Nmap, service/OUI databases, config path, and environment
netscope doctor

# LAN host discovery (ARP/ICMP + MAC vendor + DNS)
netscope discover 192.168.1.0/24

# Hybrid scan (fast Go sweep -> targeted Nmap -> TLS/HTTP probes)
netscope scan --mode hybrid --profile quick 192.168.1.0/24

# Pure-Go fast scan with multi-format reports
netscope scan --mode fast -p 22,80,443,8080 -c 300 10.0.0.0/24 \
  --format terminal,json,html --out-dir ./reports

# Nmap deep scan with OS detection, timing template, and diff against baseline
netscope scan --mode nmap --profile deep --timing T4 --os --diff 127.0.0.1

# Import an existing Nmap XML file, probe live TLS/HTTP endpoints, and export HTML
netscope import scan.xml --probe --format html -o report.html

# Compare saved snapshots or Nmap XML files
netscope history list
netscope diff latest scan.xml --format md

# Generate shell completions
netscope completion bash | sudo tee /etc/bash_completion.d/netscope >/dev/null
```

## Configuration File (`config.json`)

Optional defaults can be stored at `~/.config/netscope/config.json` (or passed via `--config`). CLI flags always take precedence over config file values:

```json
{
  "mode": "hybrid",
  "profile": "quick",
  "concurrency": 250,
  "probe_timeout": "1500ms",
  "timing": "T4",
  "format": "terminal",
  "no_dns": false,
  "excludes": ["192.168.1.1"]
}
```

## Project Layout

```text
netscope/
├── cmd/netscope/           # Binary entry point
├── internal/
│   ├── cli/                # Subcommands, config precedence, shell completions
│   ├── config/             # Build metadata, defaults, JSON user config loader
│   ├── engine/             # Hybrid / Nmap / Fast scan orchestration
│   ├── fastscan/           # Go worker-pool scanner, banner grabber, ARP/DNS enricher
│   ├── history/            # Snapshot persistence and diff computation
│   ├── model/              # Unified ScanResult and ScanDiff data models
│   ├── nmap/               # Safe Nmap runner and nmap.dtd XML parser
│   ├── oui/                # Nmap MAC prefix lookup & /proc/net/arp parser
│   ├── probe/              # Concurrent TLS & HTTP metadata inspector
│   ├── report/             # Terminal, JSON, CSV, Markdown, and HTML exporters
│   ├── services/           # Nmap nmap-services parser & top-ports ranking
│   └── target/             # CIDR/range/hostname/port parsing and exclusions
├── .github/workflows/      # CI tests/vet/cross-build & tag release automation
├── Dockerfile              # Multi-stage Alpine + Nmap container image
├── Makefile
├── SECURITY.md
├── CONTRIBUTING.md
├── CHANGELOG.md
└── LICENSE
```

## Authorized Use Notice

Use `netscope` only on networks and systems you own or have explicit authorization to audit. See [SECURITY.md](SECURITY.md).
