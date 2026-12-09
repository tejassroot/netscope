BINARY := netscope
PKG := ./cmd/netscope
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "0.1.0-dev")
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo "none")
BUILD_DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -s -w -X github.com/tejassroot/netscope/internal/config.Version=$(VERSION) -X github.com/tejassroot/netscope/internal/config.Commit=$(COMMIT) -X github.com/tejassroot/netscope/internal/config.BuildDate=$(BUILD_DATE)

.PHONY: all build test lint vet clean install

all: test build

build:
	CGO_ENABLED=0 go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) $(PKG)

test:
	go test -race -v ./...

vet:
	go vet ./...

clean:
	rm -rf bin/ coverage.out coverage.html

install: build
	install -m 0755 bin/$(BINARY) /usr/local/bin/$(BINARY)
