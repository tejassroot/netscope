# Security Policy

## Authorized Use

`netscope` is intended exclusively for authorized network inventory, defensive security auditing, asset discovery, and infrastructure diagnostics on systems you own or have explicit written authorization to assess.

## Built-In Safety Guardrails

- Rejects target specifications or NSE script inputs containing shell/flag-injection patterns.
- Caps CIDR/range expansion (`--max-hosts`, default `65536`) to prevent accidental Internet-wide sweeps.
- Uses non-destructive probes for banner grabbing, TLS certificate inspection, and HTTP metadata collection.
- Escapes all untrusted banner/title/subject strings in generated HTML reports via `html/template`.

## Reporting a Vulnerability

If you discover a security issue in `netscope` (for example, XML/HTML injection, command argument handling, or path traversal in snapshot storage):

1. **Do not** open a public issue with exploit details before coordination.
2. Open a private GitHub Security Advisory on `tejassroot/netscope` or contact the maintainer with reproduction steps and affected versions.
3. Expect an acknowledgment within 72 hours and a coordinated fix release.
