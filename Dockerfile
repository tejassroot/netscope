# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder
WORKDIR /src

COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal

ARG VERSION=0.1.0
ARG COMMIT=docker
ARG BUILD_DATE=unknown

RUN CGO_ENABLED=0 go build \
    -ldflags "-s -w -X github.com/tejassroot/netscope/internal/config.Version=${VERSION} -X github.com/tejassroot/netscope/internal/config.Commit=${COMMIT} -X github.com/tejassroot/netscope/internal/config.BuildDate=${BUILD_DATE}" \
    -o /out/netscope ./cmd/netscope

FROM alpine:3.21
RUN apk add --no-cache nmap nmap-nselibs nmap-scripts ca-certificates

COPY --from=builder /out/netscope /usr/local/bin/netscope

ENV NETSCOPE_HISTORY_DIR=/data/history
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/netscope"]
CMD ["--help"]
