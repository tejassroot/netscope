# Contributing to netscope

Thank you for contributing to `netscope`.

## Development Setup

Requirements:
- Go 1.21+ (`go.mod` targets Go 1.27.4)
- `nmap` installed in `PATH` (optional for `fast` mode; used by `hybrid` and `nmap` modes)

```bash
git clone https://github.com/tejassroot/netscope.git
cd netscope
make test
make build
```

## Pull Request Checklist

1. Format code cleanly (`gofmt -s -w .`).
2. Verify zero `go vet ./...` issues.
3. Pass all tests with race detection (`go test -count=1 -race ./...`).
4. Add unit or integration tests for new CLI flags, parsers, or report formats.
5. Keep dependencies at zero third-party Go modules unless strongly justified.
