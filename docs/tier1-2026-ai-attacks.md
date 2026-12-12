# Tier-1 2026 AI-Agent Attack Probes (`harness/tools/tier1_surface.py`)

Three high-signal, zero-dependency Python probes execute the highest-hit-rate web and API attack angles directly on the harness Python interpreter — no external Kali binaries required — ensuring campaigns never stall on missing host tools.

---

## Angle 1.1 — Unauthenticated APIs, Shadow Subdomains & Origin IPs (`surface_intel`)

| Mode (`surface_intel --mode …`) | What It Does | Deterministic Finding Shape |
|---|---|---|
| `ct_logs` | Mines `crt.sh` Certificate Transparency logs for hostnames issued for the registered domain (dot-boundary suffix matched); flags `dev`/`staging`/`admin`/`api`/`qa` names. Skips shared PaaS suffixes (`*.github.io`, `*.vercel.app`, etc.). | Tier B (`exposed_port_or_service`): shadow subdomains published in public CT logs |
| `origin_exposure` | Resolves the target, checks Cloudflare / AWS CloudFront / Vercel / Netlify edge ranges, and probes direct IPs with `Host` + SNI. Flags HIGH only when CDN edge markers are confirmed and a direct IP bypasses the CDN or presents a distinct origin identity. | Tier B HIGH (`exposed_port_or_service`): unshielded origin IP answering outside CDN/WAF |
| `baas_mining` | Fetches the target page and same-host JS bundles, extracts Supabase project refs, Firebase `AIza…` keys, and JWT-shaped anon keys, then verifies the live data plane (`GET https://{ref}.supabase.co/rest/v1/` with the extracted `apikey`) and probes GraphQL `__schema` introspection. | Tier A (`http_auth_bypass_diff`) when REST returns HTTP 200 using only a client-extracted key |

---

## Angle 1.2 — Side-Door Portals (`side_door_probe`)

| Mode (`side_door_probe --mode …`) | What It Does |
|---|---|
| `subdomain_sweep` | Resolves ~80 auxiliary labels (`dev`, `staging`, `help`, `helpdesk`, `wiki`, `admin`, `grafana`, etc.) on the mission domain (skipping shared PaaS roots) and HTTP-probes live hits; non-CDN-fronted hosts emit Tier B candidates. |
| `side_door` | Sweeps target and discovered in-scope hosts for phpMyAdmin, Adminer, Grafana, Kibana, Jira/Confluence, GitLab, Gitea, Mattermost, Portainer, helpdesks, Spring Actuator, `wp-admin`, `.env`, and `/actuator/env`; also flags permissive public self-registration and HTTP 401-protected admin panels. |

---

## Angle 1.3 — Unbounded API / Token Exhaustion (`api_exhaustion`)

`api_exhaustion --mode exhaustion` auto-discovers expensive endpoints from client JS bundles (`chat`, `generate`, `embed`, `semantic`, `export`, `query`, `rag` path fragments) or accepts explicit `--endpoints`, then sends a small spaced burst (`<=15` requests, paced further under `--stealth`). It inspects HTTP 429 position, `Retry-After` / `X-RateLimit-*` headers, and latency-growth ratio:

- Rate limiting enforced (`429` or `Retry-After`) → `INFO` bounded-posture record.
- Repeated HTTP `200` responses with zero metering headers → `MEDIUM` `CWE-770` (`account_posture_exposure`) unbounded-consumption finding.

---

## Runtime Safety & Reliability Controls

- **Monotonic Budget:** Every mode enforces `--budget-s` (default `100 s`, safely below the `120 s` subprocess timeout), stopping cleanly at the deadline while still emitting partial JSON findings.
- **Bounded Memory Reads:** All HTTP responses use a capped streaming read (`2 MB` default) so large or hostile responses cannot exhaust host RAM.
- **Strict Scope Filtering:** Derived CT hostnames require a dot-boundary domain suffix match, extra hosts are filtered to the mission domain, and shared PaaS suffixes skip auxiliary fan-out.

---

## Harness Wiring & Efficiency Gate

- **Adapters:** `SurfaceIntelAdapter` (`surface_exposure`), `SideDoorAdapter` (`side_door`), and `ApiExhaustionAdapter` (`api_exhaustion`) in `harness/adapters/surface.py`, registered in `harness/adapters/registry.py` with mode aliases.
- **Coverage Matrix:** Mapped to first-class areas `subdomain-exposure`, `side-door-portals`, and `api-exhaustion` in `harness/core/coverage.py`, with escalating `TECHNIQUE_TIERS` and `/pen-test-app` seed hypotheses.
- **Binary-Availability Gate (`ToolAdapter.binary_available()`):** The planner checks native and cached inner `cybersec-kali` binary availability before scheduling actions (disabled under `custom_executor` for lab rehearsals), skipping missing binaries and routing immediately to installed tools and built-in probes.
- **Verifiers:** Candidates map cleanly to deterministic verifiers (`exposed_port_or_service`, `http_auth_bypass_diff`, `account_posture_exposure`) for Keep/Discard ratcheting and SARIF/Markdown reporting.
