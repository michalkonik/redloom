# Security Policy

## Authorized Use Only

**Bounties Hunter** is an open-source security assessment and bug bounty research harness designed strictly for **authorized security testing**:

- Systems and networks you own,
- Isolated local lab/benchmark environments (`127.0.0.1`), or
- Targets explicitly covered by a written bug bounty program policy or engagement authorization.

Operators are solely responsible for configuring accurate allowlists, exclusions, and rate limits in `ScopeGuard` and complying with applicable laws and program rules.

## Built-In Safety Controls

- **Loopback-Only Control Plane:** `ServerConfig` enforces `127.0.0.1` binding so the UI and control API are never exposed to LAN or WAN interfaces.
- **Zero Cloud LLM Exfiltration:** All prompts, target profiles, and findings stay on local LLM endpoints (`127.0.0.1`).
- **ScopeGuard & Hash-Chained Audit Log:** Every tool execution is validated against explicit target allowlists and exclusions and recorded in a SHA-256 hash-chained `audit.jsonl`.
- **Loopback-Only Benchmark Lab:** All local vulnerable targets in `benchmarks/docker-compose.bench.yml` bind exclusively to `127.0.0.1`.
- **Host RAM Protection:** `ResourceGuard` continuously monitors host memory and pauses or terminates runaway child processes before OOM conditions affect the host.

## Reporting a Vulnerability in Bounties Hunter

If you discover a security vulnerability in **Bounties Hunter itself** (for example, a `ScopeGuard` bypass, command injection in a tool adapter, loopback-binding bypass, or secret leakage in logs):

1. **Do not** open a public GitHub issue with exploit details.
2. Use **GitHub Private Vulnerability Reporting** (Security tab -> *Report a vulnerability*) on this repository, or contact the maintainer directly via GitHub.
3. Include a clear description of the issue, affected files/versions, reproduction steps, and potential impact.

We will acknowledge reports within 72 hours and coordinate a fix and disclosure timeline once validated.
