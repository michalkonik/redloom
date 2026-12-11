---
name: run-nmap
description: Run cgroup-capped nmap IPv4/IPv6 service, version, and NSE vuln checks inside cybersec-kali behind scope-guard. Input - allowlisted host or CIDR.
---
# /run-nmap
- Run via `~/.tools/bin/kali-run nmap` (cgroup `--memory` + `--pids-limit` enforced).
- Start with fast service fingerprinting (`-sV -Pn --top-ports 100`) before targeted NSE vulnerability checks or IPv6 (`-6 -sV -Pn`).
- On `WAF_OR_RATE_LIMITED` or packet drop, switch to `-T2 --max-rate 50`.
