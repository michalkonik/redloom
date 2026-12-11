---
name: run-nuclei
description: Run Nuclei CVE, KEV, IoT, and misconfiguration templates behind bounties-hunter scope-guard with structured JSONL parsing. Input - allowlisted target URL/host and template tags.
---
# /run-nuclei
- Always run with `-jsonl` so `NucleiAdapter` parses matches deterministically.
- Scope templates tightly first (`-tags kev,misconfiguration` or `-tags router,iot,cve`) to prevent timeouts; broaden only if fast.
- On `WAF_OR_RATE_LIMITED`, switch automatically to stealth profile (`-rl 5 -c 2`).
