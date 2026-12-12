# Tier-1 2026 AI-agent attacks (playbook → harness capability)

Source: 2026 field reports of successful AI-agent intrusions (BOSSAI, ARTEX/THN, Gambit-class
scans, Aviatrix-style cost exhaustion). The three Tier-1 angles below are the cheapest,
highest-hit-rate attack classes an autonomous bounty hunter must execute reliably. They are
implemented as **built-in Python probes** — no Kali binaries required — so a campaign never
starves on missing tools (the exit-127 failure class observed in the first live ITC run).

## Angle 1.1 — Unauthenticated APIs, shadow subdomains, origin IPs

| Probe (`surface_intel --mode …`) | What it does | Finding shape |
| --- | --- | --- |
| `ct_logs` | Mines crt.sh Certificate Transparency logs for every hostname ever issued for the registered domain; flags dev/staging/admin/api/qa names | Tier-B exposure: shadow subdomains published in public logs |
| `origin_exposure` | Resolves the target, loads Cloudflare/AWS-CloudFront/Vercel/Netlify public ranges, then answers directly per-IP with `Host`+SNI. CDN-range IPs and edge-identity responses (e.g. `server: Vercel`) are NOT flagged (verified live against app.intothecryptoverse.com) | Tier-B HIGH: origin answers outside CDN → WAF bypass surface |
| `baas_mining` | Pulls the page + same-host JS bundles, extracts Supabase project refs / Firebase `AIza…` keys / JWT-shaped anon keys, then **proves** the data plane: GET `https://{ref}.supabase.co/rest/v1/` with the extracted `apikey`, plus GraphQL `__schema` introspection on common paths | Tier-A when REST returns 200 with client-extracted key only |

## Angle 1.2 — Side-door portals

| Probe (`side_door_probe --mode …`) | What it does |
| --- | --- |
| `subdomain_sweep` | Resolves ~80 aux labels (dev/staging/help/helpdesk/wiki/admin/grafana/…) on the registered domain and HTTP-probes every hit; non-CDN-fronted live hosts are Tier-B candidates (live example: `grafana.intothecryptoverse.com`) |
| `side_door` | Path sweep on target + extra hosts: phpMyAdmin, Adminer, Grafana, Kibana, Jira/Confluence, GitLab, Gitea, Mattermost, Portainer, helpdesks, Spring Actuator, wp-admin, `.env`, `/actuator/env`…; also flags **permissive public self-registration** (the disposable-account precondition for agent abuse) and 401-protected panels (default-credential follow-up) |

## Angle 1.3 — Unbounded API/token exhaustion

`api_exhaustion --mode exhaustion` auto-discovers expensive endpoints from client bundles
(chat/generate/embed/semantic/export/query/rag path fragments) or takes `--endpoints`, then
sends a small spaced burst (≤15 requests). It records HTTP 429 position, `Retry-After` /
`X-RateLimit-*` headers and latency-growth ratio:

* enforcement seen (429 or `Retry-After`) → INFO “bounded” posture finding;
* repeated 200s with zero metering headers → MEDIUM CWE-770 unbounded-consumption finding.

## Harness wiring

* Adapters: `harness/adapters/surface.py` (`SurfaceIntelAdapter`, `SideDoorAdapter`,
  `ApiExhaustionAdapter`), registered in `harness/adapters/registry.py`; modes are tool aliases.
* Probes: `harness/tools/tier1_surface.py` (run: `python -m harness.tools.tier1_surface --mode <m> <target>`).
* Coverage: three new first-class areas — `subdomain-exposure`, `side-door-portals`,
  `api-exhaustion` (`harness/core/coverage.py`) — with layers `surface_exposure`, `side_door`,
  `api_exhaustion` in `ALL_ASSESSMENT_LAYERS`, tiered variations in `TECHNIQUE_TIERS`, and
  seeded hypotheses in the `/pen-test-app` template. Breadth-first discipline gives each
  applicable area `min_tries_per_area` tries before any drill-down.
* Verifier mapping: candidates use existing deterministic types (`exposed_port_or_service`,
  `http_auth_bypass_diff`, `account_posture_exposure`) so KEEP/DISCARD ratchet and SARIF
  reporting work unchanged.

## Efficiency gates (the exit-127 fix)

* `ToolAdapter.binary_available()` is now part of the planner contract: `_variation_candidates`,
  the deterministic plan, and the LLM novelty gate all skip tools whose binary is absent, so a
  Kali-less host spends zero iterations on nmap/nuclei/whatweb crashes.
* Lab/custom executors (`custom_executor=…`) disable the availability gate — rehearsals still
  emulate installs.
* Fallback commands embed a per-component tag so two areas can never collide on the novelty
  gate and starve a whole layer to EXHAUSTED with zero tries.
* The planner prompt now receives `AVAILABLE INSTALLED TOOLS` and is instructed to prefer
  built-in probes over missing binaries and to re-target discovered hostnames.
* Kali-wrapped adapters verify the INNER binary once (cached `kali-run <exe> --version`), so a
  missing nmap/nuclei inside a present wrapper no longer slips past the gate.

## Reviewer hardening pass (team-reviewer, PR #12)

* Every mode runs against a monotonic `--budget-s` deadline (default 100 s < the 120 s executor
  kill): bursts/path sweeps stop at the deadline and still emit partial JSON findings.
* All response bodies from arbitrary/derived hosts go through a capped streaming read (default
  2 MB) — a hostile host cannot OOM the probe.
* `origin_exposure` flags HIGH only with CDN evidence at the edge (baseline CDN markers +
  genuine bypass or distinct identity); without a CDN baseline the pass is recorded as
  inconclusive instead of a false positive. Vercel edge ranges embedded (its public feeds 404).
* Derived fan-out is scope-filtered: CT names need a dot-boundary suffix match; extra hosts are
  filtered to the mission domain; PaaS-suffixed targets (`*.github.io`, `*.vercel.app`, ...) skip
  aux-host sweeps and CT suffix mining instead of hammering third-party tenants.
* `--stealth` now paces exhaustion bursts (low-and-slow WAF variant); fallback command salt
  widened and keyed on component+hypothesis id.
