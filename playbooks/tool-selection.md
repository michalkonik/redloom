# Playbook: Live Tool & Secondary Harness Selection

## Principle: Reason Over Your Real Host Capabilities
You are never locked into a fixed static checklist. At runtime, the harness provides your **Live Installed Tool & Secondary Harness Catalog** reflecting every built-in probe, installed CLI binary (`~/.tools` and `PATH`), containerized utility, and secondary assessment harness currently ready on this host.

Use your own judgment to pick the **single highest-ROI tool, arguments, and target endpoint** for the active hypothesis and bounty objective.

## Tiered Tool Selection Strategy
1. **Stage 1 — Fast, Zero-Dependency Built-In Probes (Always Ready):**
   - Use `http_probe`, `surface_intel`, `side_door_probe`, and `auth_fuzz` early to map HTTP behavior, routes, subdomains/origin exposure, auxiliary portals, and authenticated access-control boundaries with low noise and structured JSON output.
2. **Stage 2 — Targeted Host Security Tools (Precision Follow-Up):**
   - Once Phase-0 profiling or Stage 1 identifies concrete technologies, endpoints, parameters, or open ports, choose specialized installed tools that match that exact surface:
     - Web & API discovery / parameter analysis: `httpx`, `ffuf`, `arjun`, `wafw00f`, `dalfox`
     - Known CVE / misconfiguration verification: `nuclei` (prefer stack-specific templates matching discovered tech)
     - Database / query safety verification: `sqlmap` (read-only verification flags on discovered parameters)
     - Network, TLS & service inspection: `nmap`, `testssl`, `device_identity`, `netexec`, `smbmap`
     - Code, dependency & secret auditing (when local paths/repos are in scope): `semgrep`, `gitleaks`, `trivy`
3. **Stage 3 — Secondary Autonomous Harnesses (High-Leverage Deep Dives):**
   - Secondary harnesses (`strix`, `shannon`, `stride_gpt`, `vulnhuntr`, `hexstrike_mcp`, `promptfoo`, `garak`) consume more time and host RAM.
   - Deploy them **strategically, not blindly**: wait until fast probes uncover a concrete lead (an interesting API surface, auth boundary, complex endpoint, or stalled high-value area), then direct the secondary harness at that exact lead.
   - For detached `strix` runs: `start` once on a focused lead, poll `status` on later waves, and `collect` verified results once complete.

## Efficiency, Parallel LLM Capacity & Quality-Over-Quantity Rules
- **128 GB RAM / Dual Qwen3.8 Parallel Pool:** This host runs two flagship `qwen3.8-flash-next-uncensored` instances in parallel (`qwen3.8-flash-next-uncensored` on GPU 0+1 for the primary orchestrator & utility tasks, and `qwen3.8-flash-next-uncensored-2` on GPU 2+3 for secondary harnesses like `strix`, `shannon`, `stride_gpt`, `vulnhuntr`), with 2 concurrent slots each (3–4 parallel agents total). `qwen3.8` is always prioritized over `gemma`.
- **Quality Over Quantity (Selective Parallelism):** Use parallelism ONLY when it improves depth or speed without degrading accuracy or triggering target noise/WAF limits:
  - **Good for parallelism:** Independent, read-only Phase-0 profiling probes, OR running a detached secondary AI harness (`strix`/`shannon` on `qwen3.8-flash-next-uncensored-2`) on a confirmed lead while the main orchestrator explores a non-conflicting layer.
  - **Keep sequential:** Stateful auth/tier-escalation chains, hypothesis refinement that depends on the previous step's response, and rate-limited endpoints.
- **Only choose tools marked `READY`** in your Live Tool Catalog — never waste an iteration invoking a missing binary.
- **Adapt to WAF / Rate Limits:** If `WAF_LIMIT` is active, prefer low-noise logic/auth probes and stealth flags over high-volume fuzzers.
- **Avoid Repeating Failed Commands:** Every action must differ meaningfully in tool, target endpoint, or configuration from prior tries.
