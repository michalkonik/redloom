---
name: pen-test-app
description: Authorized web and API penetration test (pen-test) workflow proving unauthorized access, auth bypass, IDOR, SQLi, or CVE exposure via bounties-hunter. Input - target URL/repo, scope allowlist, and objective.
---
# /pen-test-app

## Purpose
Run a deterministic, non-destructive security assessment of an owned or explicitly authorized web/API application using the local `bounties-hunter` harness.

## Workflow
1. Confirm target scope allowlist (`allowlist.json`, `non_destructive_only: true`) and Autonomy Mode (`interactive`, `semi-autonomous`, or `autonomous`).
2. Seed threat model & static checks (`STRIDE GPT`, `Semgrep`, `Gitleaks`, `Vulnhuntr`) when source paths are in scope.
3. Map reachable attack surface (`subfinder` -> `httpx` -> `katana` -> `whatweb` -> `wafw00f` -> `ffuf` -> `arjun`) and scan with `Nuclei` + `testssl.sh`.
4. Verify authentication, token/JWT, authorization/IDOR, and database query safety (`mitmproxy`, `jwt_tool`, `Schemathesis`, `sqlmap`, `dalfox`, `commix`, `Strix`, `Shannon`).
5. Validate every candidate finding through deterministic Tier A/B verifiers (`harness/core/verifiers.py`) and export Markdown + SARIF + JSON handoff reports.
