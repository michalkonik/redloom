# TASK-15 — Interactive HTTP Repeater and Isolated Python PoC Execution

Status: implementation plan; no runtime changes implemented by this document.

Reviewed: 2026-12-14 against fetched `origin/main` at `46646d0` (PR #51, TASK-14), following the initial analysis at `77e6f9f`. The working branch was left unchanged; main was inspected and tested in a temporary source snapshot.
Backlog: [TASK-15](./DEVELOPMENT_TASKS_BACKLOG.md). Required dependency: TASK-09. TASK-10/11 provide useful integrations but do not become new mandatory backlog dependencies. Follow the backlog branch/PR protocol when implementing; do not mark TASK-15 complete for creating this plan.

## 1. Outcome and bounty efficiency

Give operators and local LLM workers two deterministic actions: change a captured request and inspect the resulting evidence (`http_replay`), or run a short, isolated Python experiment (`poc_sandbox_exec`). Optimize for verified, reproducible, program-eligible findings per request and per unit of operator time. More requests, status-code differences, and scripts that exit successfully are not measures of bounty success. Rewards and duplicate status remain external outcomes, not something the tool can guarantee.

The main workflow is capture → select an impact hypothesis → establish a valid baseline → change one variable → compare with a negative control → preserve evidence → request independent verification. Favor object ownership, tenant boundaries, entitlement checks, and application-specific logic when the observed surface and program eligibility support them. Do not rank findings by unsupported payout assumptions.

Keep the replay/diff/persistence path independent of LLM calls. The local model proposes experiments and interprets bounded summaries; code enforces policy, measures responses, and preserves evidence.

## 2. Current state and concrete gaps

These findings come from source inspection, not a live benchmark or an assertion that the entire application currently passes tests.

| Existing component | Observed behavior | TASK-15 consequence |
| --- | --- | --- |
| `harness/tools/proxy_capture.py` | Managed, per-mission loopback mitmdump daemon and serialized scope policy | Reuse lifecycle and health reporting; add a distinct enforcement profile for PoCs rather than trusting a capture profile implicitly. |
| `harness/tools/mitm_capture_addon.py` | Scope evaluation, redaction, session extraction, direct SQLite insertion; default body excerpt cap is 4,096 characters | Centralize policy semantics and extend both persistence paths. Existing rows are lossy templates, not raw wire recordings. |
| `schemas/mission.sql` | `captured_traffic` stores JSON dictionaries for headers, request text, response excerpt; no `source` column or full-response hash | Add provenance, fidelity metadata, replay linkage, and explicit migration of existing databases. |
| `harness/core/memory.py` | Capture/session CRUD plus TASK-14 authz-matrix upsert/list/count/delete | Reuse existing matrix APIs; add mission-qualified traffic lookup, immutable experiment history and linkage, migrations, and pagination. |
| `harness/tools/browser_crawler.py` | Assisted Account A/B session capture; origin/storage/header metadata in a mode-0600 `sessions.json` | Resolve credentials at execution time in trusted code. Do not expose the vault to Python scripts. |
| `harness/policy/scope_guard.py` | `authorize()` and a thread-safe token bucket owned by each guard, keyed by normalized target/tool | Action admission does not cover every emitted HTTP request; separate processes do not share an aggregate request budget. |
| `harness/core/runner.py` | Command-hash duplicate suppression and automatic recovery/retries | Explicit verification repeats need a bounded purpose; retries must not repeat potentially committed writes. |
| `harness/models.py` | `PlannedAction.args` is a string list; `StructuredToolResult` already has signals/artifacts/error fields | Use validated request manifests plus adapters, not Python code or credentials in CLI arguments. |
| `harness/adapters/registry.py`, `harness/core/planner.py` | Existing tool registration and planning ladders | Neither TASK-15 action is currently registered or implemented. |
| `pyproject.toml` | `httpx` dependency, but no HTTP/2 extra, h2, or PyJWT declared | Pin/test a sandbox environment separately; use PyJWT distribution for the `jwt` import. |
| `harness/server/app.py` | Existing mission lifecycle, artifact, session, and event routes | Add mission-scoped replay/run routes and a small operator workspace. |

TASK-14 is now implemented on main: `harness/tools/autorize_engine.py`, `harness/adapters/authz.py`, registry/catalog wiring, `authz_matrix`, and 19 tests. The older local `task-14.md` describes a broader proposed schema than the merged implementation; use merged code as the compatibility baseline. Neither TASK-15 action exists yet. The TASK-14 commit did not change `planner.py`, `runner.py`, `ScopeGuard`, or the capture schema, so those integration gaps remain.

### Main-branch change review: required integration work

| Merged TASK-14 behavior | Required development action |
| --- | --- |
| `_send()` owns HTTPX calls and a per-run synchronous `RateBudget`; run/recheck clients use `verify=False` | Route every matrix request, canary seed, read-back, restore, and recheck through the shared TASK-15 transport/egress service. Remove the parallel unguarded send path; use explicit CA configuration. Keep existing CLI/result compatibility. |
| One client in `run_matrix()` carries response cookies across identities | Separate session/cookie contexts and prevent proxy injection from merging A credentials into B or anonymous requests. A network-free MockTransport probe reproduced an A response cookie on the next anonymous request. Add a real cookie-auth fixture before claiming valid differential proof. |
| `_vault_identity()` selects the first storage-state cookie and guesses tokens from localStorage; origin argument is not used to filter these credentials | Replace with the origin/path/expiry-aware resolver in section 5. Preserve supported explicit identity sources through typed trusted configuration; do not inherit ambient host credentials into sandbox execution. |
| `authz_matrix` uniqueness is `(mission_id, endpoint_template, variant)`; templates normalize IDs and omit query/body/GraphQL operation | Treat matrix rows as a latest summary, not unique experiment identity. Add exact experiment linkage without replacing the public summary API. Keep tenant/object/control cases and operations distinct. |
| `_write_artifact()` overwrites a template/variant-derived path; stores response excerpts and header fingerprints, with no request body | Write immutable per-execution manifests and artifacts with complete supported mutation semantics and redaction. Legacy evidence is explicitly incomplete and cannot be upgraded by assumption. |
| `mode_recheck()` reconstructs a GET with no body and uses a saved baseline excerpt; it does not reconstruct all original method/header/path variants | Replace inference from variant names with exact saved manifest replay. Legacy rows lacking exact method/path/body/slot become `NEEDS_RECAPTURE` in experiment detail, remaining `PENDING` in the legacy matrix. Never silently retry a different request. |
| `classify_variant()` uses broad volatile-key removal; `_CURRENT_TEMPLATE_PATH` and `client_holder` are module-global state | Use explicit per-experiment context, narrowly configured diff rules, and immutable inputs. Avoid importing mutable globals into the shared concurrent service. |
| Confirmed matrix candidates can be directly inserted into findings as `TIER_A` | New TASK-15 observations must not inherit promotion from a legacy summary row or old excerpt. Preserve the existing supported pipeline, but require complete fresh differential evidence for any newly promoted result through the integrated engine. Full independent verification remains TASK-27. |

Review validation: on an isolated source snapshot of `46646d0`, `.venv/bin/pytest -q tests/test_autorize_engine.py` passed **19 tests**. Two network-free probes confirmed cross-identity cookie carryover and query-operation template-key collapse. Passing the existing suite does not establish sandbox isolation, exact recheck fidelity, or cookie-auth correctness; add the regression cases below.

## 3. Resolve the backlog's implementation ambiguities

1. **A venv and proxy variables do not isolate arbitrary Python.** Scripts can ignore environment proxies, open raw sockets, spawn children, or read the host filesystem. Kernel-enforced network/filesystem/process isolation is required for enabling this action. `nsjail` can remain an optional backend, but an enforcement backend cannot be optional.
2. **Raw authenticated bytes conflict with secret-free evidence.** Persist a fully rendered, redacted request transcript and typed secret references, plus a replay manifest. Keep live credentials only in the existing protected vault and trusted runtime memory. Do not store plaintext authenticated wire dumps as evidence. State this deviation explicitly in implementation documentation.
3. **HTTPX replay is application-level replay.** It may normalize headers/framing; HTTP/2 has no HTTP/1 request-line wire representation. Promise deterministic rendering and equivalent application requests, not byte-identical transport across protocols. For a secret-free HTTP/1 fixture, assert the supported rendered request bytes at the fixture receiver. Exclude ambiguous framing and request-smuggling payloads from this transport.
4. **No automatic union with the benchmark lab.** Benchmark targets are allowed only for a benchmark mission explicitly scoped to their exact origins. A production program mission cannot inherit access to all loopback services.
5. **The write marker is intent, not authorization.** Mission/program permission and action-level permission must independently authorize a write. Strip the marker before upstream transmission.

## 4. Architecture and file map

All paths below are repository-relative. New module names and API routes are proposed contracts.

| File | Work |
| --- | --- |
| `harness/tools/http_repeater.py` | Public facade, CLI dispatch for the two actions, validated replay orchestration. |
| `harness/core/http_experiments.py` (new) | Typed manifests/results, deterministic renderer, baseline validation, bounded semantic/text diffs. |
| `harness/policy/http_egress.py` (new) | Request policy, authoritative TASK-15 budget broker, DNS/destination checks, write gates. |
| `harness/tools/poc_sandbox.py` and `_poc_worker.py` (new) | Isolated launcher, run lifecycle, minimal worker entrypoint. |
| `harness/tools/poc_egress_addon.py` (new) | Enforcement profile composed with existing capture logic; pre-connect and request checks, correlation and capture. |
| `harness/tools/autorize_engine.py`, `harness/adapters/authz.py` | Adopt shared transport/session resolution, exact pending replay, evidence links, safe write sequences, and existing CLI compatibility. |
| `harness/adapters/http_repeater.py` (new) | Explicit adapters named `http_replay` and `poc_sandbox_exec`; validated manifest-file inputs. |
| `harness/policy/scope_guard.py` | Pure request-authorization hooks reusable without consuming an action-level rate token. |
| `harness/tools/proxy_capture.py`, `mitm_capture_addon.py` | Managed enforcement profile, health checks, shared redaction/provenance, capture writer migration. |
| `schemas/mission.sql`, `harness/core/memory.py` | Additive schema, existing-DB migrations, replay/run persistence and indexed queries. |
| `harness/adapters/registry.py`, `core/planner.py`, `core/runner.py`, `core/orchestrator.py` | Registration, context injection, budget-aware selection, verification repetition and safe recovery. |
| `harness/core/host_doctor.py`, `core/onboarding.py`, `core/resource_guard.py` | Backend/venv health, explicit provisioning, resource admission and cleanup diagnostics. |
| `harness/server/app.py` and existing UI assets | Repeater workspace and sandbox run status/cancellation. |
| `tests/test_http_repeater.py`, `tests/test_poc_sandbox.py`, `tests/test_http_egress.py` (new) | Behavior, isolation, migration, and end-to-end coverage. |
| `docs/traffic-capture.md`, `docs/tools-and-subharnesses.md`, `docs/operations-and-onboarding.md` | Usage, limitations, backend setup, troubleshooting, evidence handling. |

Keep the runtime service mission-owned. HTTP pools, capture handles, and budget state survive individual action calls; adapters delegate through a trusted local control channel. Do not create a fresh limiter or proxy on every replay. Authenticate the channel and bind requests to mission/run context issued by the parent.

## 5. `http_replay` contract

Proposed input:

```json
{
  "traffic_id": 123,
  "auth_slot": "account_b",
  "overrides": {
    "method": "GET",
    "path": "/api/orders/owned-test-object",
    "query": [["expand", "owner"]],
    "headers": [["Accept", "application/json"]]
  },
  "baseline_replay_id": 45,
  "purpose": "ownership_check",
  "http2": false,
  "allow_write": false,
  "max_requests": 1,
  "timeout_s": 15
}
```

The trusted caller supplies mission/program identity; a manifest cannot change it. Query/header collections preserve ordering and repeated fields. Define explicit set/delete operations for query, headers, and cookies; deletion differs from assigning an empty value. Permit exactly one body mode: JSON, text, or base64 bytes. JSON is serialized deterministically; opaque bodies remain opaque. Reject CR/LF injection, invalid methods, conflicting body modes, userinfo URLs, ambiguous framing, and stale content-length overrides.

Execution sequence:

1. Fetch the traffic row using both mission ID and traffic ID; reject cross-mission access identically to missing access. Check size/fidelity before sending. Redacted placeholders, truncated bodies, and binary omissions require supplied replacements or produce `TEMPLATE_INCOMPLETE`; never send `[REDACTED]` as a credential/body value.
2. Apply typed overrides, calculate effective URL and content length, and reauthorize the final scheme/host/port/path. `Host` and HTTP/2 authority cannot silently retarget requests.
3. Resolve A/B/anonymous against the existing session format. Remove inherited auth, cookies, CSRF, and alternate API-key headers before slot substitution. Respect cookie domain/path/secure/expiry and exact origin restrictions; never promote localStorage values into headers by guessing. Anonymous means no inherited credentials or pooled cookies. Reject expired sessions as `AUTH_REQUIRED`.
4. Add required program headers in trusted code; deny attempts to delete them. Apply write permission, request quota, scope, and rate policy at the actual egress point.
5. Send through a bounded HTTPX pool with explicit proxy configuration and `trust_env=False`. Keep separate credential/cookie contexts per mission/origin/slot and experiment where state isolation is needed. Connection reuse must not imply shared cookie jars; include proxy/TLS/protocol configuration in pool keys. Anonymous sends no persisted or newly learned authentication cookies unless an explicitly defined anonymous-flow fixture requires isolated non-auth cookies. Verify TLS using the sandbox proxy CA as appropriate; never disable verification globally.
6. Default `follow_redirects=False`. An explicit bounded redirect mode checks every hop, consumes quota per hop, and strips credentials across origins. Retry only provably unsent failures within the budget; do not retry writes after uncertain transmission.
7. Stream and bound compressed/decompressed response sizes, calculate a full-body hash only if the complete body was consumed, and record hash scope and truncation. No response-sized memory allocation or unbounded diff.
8. Persist the redacted rendered request, result, baseline linkage, and capture correlation before returning the artifact references.

Result includes `replay_id`, `traffic_id`, `capture_id`, status, redacted headers, elapsed time, HTTP version actually negotiated, bounded body excerpt, body hash/hash scope, truncation flags, baseline ID, raw-text unified diff, semantic diff, policy decision, request count, evidence references, and a typed error. HTTP/2 requested and HTTP/2 negotiated are distinct; ordinary HTTP/2 support does not implement TASK-16's single-packet engine.

### Baseline and comparison rules

An old capture is a historical comparison, not a freshly verified baseline. Mark missing/full-body-incomplete baselines explicitly. When required, obtain a fresh baseline as a separate budgeted request and reuse it only for the same template, auth/session generation, effective request, policy version, and short freshness window. State-changing baselines require explicit authorization and controlled fixture state.

Provide both a bounded redacted text diff and a structural JSON diff. Normalize only explicitly configured volatile JSON paths; include the ignored paths in evidence and preserve a strict redacted view. Never normalize away ownership, tenant IDs, role fields, amounts, or canaries. Distinguish auth denial, login redirects, soft-404, generic errors, incomparable responses, and actual protected-object matches. A hash, status, length, or timing delta alone is an observation and cannot promote a finding.

## 6. Python sandbox and enforced egress

### Day-one enforcement backend

Implement and test one Linux backend before exposing `poc_sandbox_exec`: user/mount/PID/network namespaces with dropped capabilities, no-new-privileges, seccomp restrictions, cgroup-v2 limits, and a minimal read-only Python runtime. A container implementation is acceptable only if it provides the same isolation and dedicated network policy; never mount the Docker socket or use host networking. Do not fall back to a plain subprocess when setup fails. Surface `SANDBOX_UNAVAILABLE` with a diagnostic.

Use a network namespace with default-deny IPv4 and IPv6 egress. Permit only a per-run loopback relay that forwards over a narrowly mounted Unix socket to the trusted host-side loopback proxy. This avoids exposing the host loopback namespace or inventing a reachable host `127.0.0.1` inside the sandbox. Configure the relay/proxy bridge with an authenticated run identity; no generic TCP forwarding or other host sockets are mounted. Deny external DNS/UDP/raw sockets and namespace changes. Test the actual selected backend on the deployment host before advertising READY.

The trusted proxy owns upstream DNS/TLS/network access. Use lazy upstream connection establishment; validate CONNECT authority before any upstream connection, intercept HTTPS, validate effective request destination again before forwarding, and disallow opaque CONNECT passthrough/upgrade tunnels. Check resolved A/AAAA addresses, explicit exclusions, metadata/private/loopback access policy, and pin the approved address for the connection while preserving hostname/SNI and certificate verification. Public domain scope does not authorize rebinding into private services. Explicit private lab origins remain supported under separate mission policy.

### Runtime and resources

- Dedicated immutable venv with pinned/tested Python-compatible `httpx[http2]`, `h2`, `PyJWT`, and `cryptography`; no runtime pip/install access. Python 3.11+ compatibility must match the project.
- Initial configurable caps: 60 seconds wall time, 30 seconds CPU, 512 MiB cgroup memory, 32 tasks, 64 open FDs, 16 MiB scratch/artifact quota, 64 KiB retained stdout and stderr tails, 20 HTTP attempts, one concurrent sandbox per mission. Tune using fixture measurements; these are proposed defaults, not measured optimum values.
- Also apply `RLIMIT_AS/CPU/NPROC/NOFILE/FSIZE`, disable core dumps, and enforce limits for descendants with cgroups. Avoid unsafe `preexec_fn` setup in a threaded server; perform isolation/rlimits in the dedicated launcher. NPROC alone is not reliable per-run containment.
- Read-only runtime/CA/source; private temporary `/tmp` and scratch output only. No home directory, repository tree, `sessions.json`, mission DB, SSH keys, device access, or inherited file descriptors. Narrow environment containing proxy URLs, dedicated CA path, locale, and sandbox-local paths only.
- Trusted proxy resolves selected auth slots and injects credentials per authorized origin. Scripts receive only opaque run/session handles. Do not let capture callbacks overwrite Account A/B vault contents based on malicious script traffic.
- Kill the run cgroup on timeout, cancellation, proxy failure, output flood, memory exhaustion, or task limit. Reap descendants, close IPC, and remove temporary mounts/namespace/relay state. Never kill unrelated host processes.

### Program writes and request logging

For POST/PUT/PATCH/DELETE, effective write methods carried by headers/query overrides (including `X-HTTP-Method-Override`), and any configured state-changing operation, require all of: program permission, mission permission, action `allow_write`, and `X-BH-Allow-Write: 1`. The proxy strips the marker and all internal routing/auth handles before upstream transmission. GraphQL mutations over any verb and known state-changing GET endpoints use the same gate; classify known GraphQL operations with a bounded parser and reject unknown persisted operations in read-only mode unless a trusted operation map establishes they are reads; method alone cannot prove non-destructiveness. Unknown application semantics remain explicit uncertainty.

The proxy, not a script-set header or shared account-label file, assigns `source='poc_sandbox'`, mission, run, account, and sequence number. Persist every emitted HTTP exchange to `captured_traffic`; separately record blocked attempts so a denied request is never represented as a successful upstream exchange. Redact URLs/query values, headers, bodies, stdout, exceptions, and artifacts. Use structured key redaction plus known-secret substitution; arbitrary encoded secrets cannot be perfectly identified, which is another reason scripts must not receive vault secrets.

Return `{run_id, status, stdout_tail, stderr_tail, exception, exit_code, termination_reason, artifacts, requests_made, blocked_attempts, request_count, duration_ms}`. Trusted proxy records are authoritative. Successful script exit is not vulnerability proof. Artifact collection rejects symlinks, traversal, special files, and quota overruns; only permitted regular files enter the redaction/export pipeline.

## 7. Persistence, provenance, and migration

Add versioned, idempotent migrations in `MissionStore`, not just fresh-schema SQL. Existing capture addons open the DB directly; migrate before launching them and retain compatibility defaults for old inserts. Apply ALTER/backfill steps before indexes or queries referencing new columns; merely executing the entire new schema first can fail on an old table. Test upgrade order from a real TASK-14 database snapshot.

- Extend `captured_traffic` with `source` (default `proxy_capture`), `run_id`, `replay_id`, `correlation_id`, fidelity/truncation metadata, and response hash/hash scope where available. Leave historical rows explicitly legacy/incomplete rather than fabricating complete hashes.
- `http_replays`: mission/program IDs, template traffic ID, baseline replay ID, capture ID, purpose/hypothesis, policy/session versions, canonical redacted manifest, execution fingerprint, status/error, timings, response metadata, artifact paths/digests, creation time.
- `poc_runs`: mission ID, code digest, immutable environment version, limits, allowed auth-slot handle references and per-request selection linkage, policy digest, lifecycle state, termination reason, request counts, output/artifact references, timestamps.
- `poc_request_attempts`: mission/run ID, sequence, allowed/blocked decision and reason, sanitized destination, capture ID when emitted, timing. Bound retained attempt logs and terminate on floods.
- Index mission/template/time and mission/run/sequence. Define foreign keys and mission-qualified lookup for all routes. Use WAL, bounded lock retries, and transactions for related state writes; correlate asynchronously arriving capture records without duplicates.

Store manifests and redacted transcripts under mission-owned artifact directories with atomic writes and mode 0600. A transcript digest is a digest of the redacted artifact, not proof of original authenticated wire bytes. Secret references use origin/account/field selectors without literal values; export uses placeholders and instructions to obtain fresh sessions. Retention and deletion cover related rows, scripts, transcripts, and scratch files. A process crash moves running experiments to interrupted/unknown; never auto-resend an uncertain write during recovery.

## 8. Planner, runner, UI, and efficiency policy

### Precision selection

Use existing API graph identifiers/account context when available. Rank proposed experiments by a transparent heuristic: eligible impact hypothesis × boundary/ownership evidence × novelty × probability of an interpretable result, divided by estimated requests plus runtime/setup cost. Log the inputs and reasons; do not present heuristic values as calibrated payout probabilities. Start with one mutation, one adequate baseline, and one negative control; expand only after a meaningful signal. Check current program exclusions before spending requests.

Reuse fresh valid baselines and connection pools, not previous verdicts. Deduplicate identical experiments by template, mutation, account/session generation, baseline, and policy version. Preserve an explicit `purpose='verification'` repeat with parent experiment ID and a small separate budget so `runner.py` does not suppress legitimate reproduction. Do not evade duplicate suppression with arbitrary nonces. Snapshot validated source/manifests into trusted staging before execution and reference their immutable content digests in command identity so changes to a file at the same path are distinguishable. Execute those exact bytes; do not re-open a mutable user path after validation.

Default to repeater actions; use the sandbox only when sequencing, custom assertions, or multi-request application logic needs it. Stop or cool down on auth expiry, repeated 429/Retry-After, WAF challenges, unstable baselines, repeated non-informative results, request-budget exhaustion, and rising error rates. Do not bypass CAPTCHA/anti-bot gates. Cap exception summaries/diffs sent to the local model; full redacted evidence stays in artifacts. Route models only through the configured local llama-swap endpoint.

### Efficiency details the implementation must preserve

1. **One shared primitive, no per-request subprocesses.** Keep CLI adapters for entry compatibility, but a matrix run calls the persistent transport directly or uses one authenticated connection to the service. Do not start `http_replay` as a new Python process for each variant. Keep policy, session resolution, pooling, capture, and evidence logic in one implementation; TASK-14 owns variant generation and class-specific interpretation.
2. **Useful template diversity with bounded cost.** Group by method, exact origin, path shape, query names, body shape, GraphQL operation identity, auth role/tenant, and observed owner context. Select a bounded representative set including at least one A-owned object, a B-owned control, and materially different operations when present. Expand only on signals. Query/body hashes and exact object bindings belong in experiment identity; do not discard them because a path normalizes to `{id}`. Redact sensitive values before storing fingerprints, using a protected keyed digest when equality of secret-bearing inputs must be tracked.
3. **Single-flight baseline acquisition.** Concurrent consumers of the same valid baseline share one in-flight request. Account for all waiters without double spending quota. Expire on session/cookie generation changes, mutation/read-back, policy changes, known object updates, or failed controls. Reuse an already adequate captured control instead of adding a ceremonial request, but label historical controls accurately and refresh before confirmation when needed. Do not cache failures or deduplicate distinct tenant/operation cases.
4. **Budget the whole experiment.** Reserve requests and deadline headroom for the needed baseline, mutation, negative control, read-back, and authorized cleanup before beginning a stateful sequence. Reservation is capacity accounting, not an exemption from RPS or program limits. If enough capacity/time is unavailable, skip before writing. Restoration must run in a trusted, bounded finalizer on cancellation too; maintain a separate cleanup reserve within the mission's total quota, never exceed policy. Failed cleanup produces `CLEANUP_REQUIRED`, blocks further writes to the affected resource, and emits operator-visible details.
5. **Observe actual state transitions.** Before a field-write test, read the current authorized state and assert the proposed value is different; a field already set to the target is no proof. Read back the specific object as the owner, and check a control where required. Restore only touched fields using a fresh version/ETag precondition when supported; never overwrite unrelated updates using an old captured whole-body snapshot. Serialize writes per affected object and block unsafe sequences with no reliable restoration strategy. Prefer seeded disposable owned test objects to repeated mutations of shared application state.
6. **Preserve semantics before optimizing.** Compare complete bounded responses and run deterministic canary/boundary checks in trusted memory before redaction; compare redacted views only for presentation. Different sensitive values can redact to the same placeholder and must not become a false match. Return safe assertion results and evidence selectors/canary IDs, not secret contents. Broad key-name removal such as `token`, `version`, or `expiry` may erase the very impact under test; require explicit path-level normalization and keep a strict comparison result.
7. **Stop repeated low-information work.** Persist attempt reason and outcome, next eligible time, input/session/policy generation, and retry count. Queue PENDING cases only when new sessions, exact request data, baseline freshness, or another identified prerequisite makes them actionable. Distinguish unsupported, incomplete, blocked, inconclusive, and reproducible states in experiment detail. Track remaining budget per hypothesis; a PENDING summary is not a reason to run the full variant matrix repeatedly.
8. **Separate latency from evidence strength.** Measure queue wait, DNS/connect/TLS, time to headers, body read, diff, and persistence separately. Aggregate target-host backoff at the program broker. Do not interpret pooled-vs-cold connection latency as a timing flaw. Timing-sensitive work requires separate controlled experiments, not extra default repetitions in every replay.
9. **Bound total cost.** Bound in-flight requests, pending queue length, diff CPU/depth/array size, response decompression, artifact bytes, and per-mission disk growth. Apply backpressure instead of accumulating tasks. Admission happens before large body reads or namespace creation. Keep an untrusted process sandbox per run; reuse the immutable runtime and trusted proxy, not dirty interpreter state between scripts.

### Auth overrides, sandbox session handles, and protocol fidelity

Credential injection needs an explicit order: remove inherited credentials → resolve selected slot → apply explicitly authorized auth-field mutation/removal → enforce required program headers → transmit. Include an `auth_mode` such as `slot` or `explicit_test`; missing/invalid-token tests must not be silently repaired by automatic injection. Credential removal does not permit deleting mandatory bounty-identification headers. Normalize header-name comparison case-insensitively and reject duplicate security-critical authority/framing/auth fields with ambiguous meaning.

Allow a sandbox run to receive a bounded set of origin/slot-bound opaque handles when a multi-account sequence needs A, B, and anonymous. A trusted helper selects a handle per request, and the proxy verifies its membership in the run's approved set. Bind handles to mission/run/origin and expiry, strip them upstream, and never permit handles to select arbitrary vault records. Model the run record as allowed handles plus each request's selected handle, rather than a single slot if multi-account use is enabled.

Proxy-auth injection can hide HTTPX-level rendering differences. Keep both the redacted intended manifest and redacted effective upstream request, with a record of policy/auth transformations. Verify repeated headers and URL encoding at the target fixture; clients can normalize dot segments or escapes and turn a proposed path variant into a different request. Report `UNSUPPORTED_FIDELITY` rather than claim an untransmitted mutation. Default HTTPX headers and transfer framing belong to the effective representation.

For HTTP/2 record client-to-proxy and proxy-to-target protocol versions separately. Configuring `http2=True` on a client does not guarantee upstream HTTP/2 through mitmproxy, byte-exact framing, or TASK-16 concurrency behavior. Test negotiation on the actual proxy/backend combination. The launcher must prove the loopback-relay/Unix-socket mechanism works on the selected Linux backend before building the rest of the sandbox around it; prefer one verified backend to several partially implemented alternatives.

### Rate ownership

Use one authoritative TASK-15 program-keyed egress budget shared by direct replay and all sandbox requests. Every actual request, redirect, and retry consumes a token; invalid/blocked attempts count against the attempt quota without consuming upstream capacity. Avoid double charging at runner admission. In an async proxy, await scheduling rather than blocking its event loop with the current limiter's sleep. Enforce both per-run quota and aggregate program limits across concurrent runs. Bound queue waiting by cancellation/deadline. Define the exact rate contract from program rules: a token bucket may permit bursts that a strict rolling-window cap forbids. Apply the stricter specified rule, debit atomically across callers, and expire reservations on cancellation without refunding already emitted requests. Expose a replaceable interface for TASK-28; do not claim this local integration already governs unrelated CLI emitters.

### Operator surfaces

Add proposed mission routes for listing/selecting captures, POST replay, replay detail, POST PoC run, run detail/events, and cancellation. The UI offers capture → send to repeater, method/path/query/header/body editing, auth slot selection, baseline/test views, semantic/text diff, remaining budget, and evidence export. PoC editor shows run limits, stdout tails, requests, blocked reasons, and cancel. Enforce mission ownership, request size, origin/CSRF protection for loopback mutations, and escaping of captured content; never render target HTML as trusted UI. Bind server to `127.0.0.1`.

Adapters accept only allowlisted flags and safe mission-relative manifest/source paths. Derive mission context in trusted orchestration; never trust a manifest-provided mission directory. Emit the existing `StructuredToolResult` shape with replay/run IDs in `signals` and bounded summaries. Add documented typed errors without silently treating blocked/time-limited experiments as clean negative findings. Reports receive evidence references and impact observations; TASK-15 alone does not grant `TIER_A` or submit reports.

## 9. Ordered implementation and review slices

These are internal slices of TASK-15; use the backlog's task branch/PR process. A realistic estimate is 3–5 engineering days plus backend provisioning/integration variance; the backlog's 5 hours is insufficient for the isolation, migration, UI, and regression work described here.

1. **Contracts and migration:** inventory session formats and policy behavior; define typed inputs/results, fidelity states, secret-reference format, schema migration and mission-qualified CRUD. Agree the shared replay API with the merged TASK-14 implementation and preserve its CLI/result contracts. Acceptance: old/fresh DB tests and incomplete-template tests pass.
2. **Replay transport and evidence:** renderer, session resolution, bounded HTTP transport, no-auto-redirect default, fresh baseline links, semantic/text diff, redacted transcript/export. Acceptance: local guarded/vulnerable fixtures produce reproducible observations without credential crossover.
3. **Enforced proxy and budget:** reusable request policy, pre-connect/DNS checks, write gate, authenticated run context, capture provenance, authoritative request accounting. Acceptance: scope/rate/redirect/write tests observe actual target request counts.
4. **Isolated Python backend:** immutable venv, namespace/relay/backend setup, filesystem/cgroup limits, TLS trust, cancellation and artifact filtering. Acceptance: adversarial isolation suite passes on the real Linux backend; otherwise action stays disabled.
5. **Orchestration and operator workflow:** migrate TASK-14 run/recheck/canary/read-back/restore paths to the service, register actions, hook planner and runner, readiness/resource checks, API/UI, compact local model summaries. Acceptance: captured request can be edited, run, diffed, exported, and deliberately reverified; sandbox can be cancelled without leaked descendants.
6. **Benchmark and docs:** run deterministic local gate and relevant existing regressions, measure efficiency, document limits and rollback. Only then mark TASK-15 complete in the backlog PR.

## 10. Verification matrix and release gates

Tests must use local authorized fixtures; no live bounty target is needed to validate this implementation. Kernel isolation tests must launch an actually isolated process, not mock socket denial. Run dangerous process/memory fixtures only inside the verified backend.

| Area | Required cases and observable acceptance |
| --- | --- |
| Rendering | Unchanged replay; method/path/query/header/cookie/body overrides; repeated fields; binary input; malformed manifests; exact supported secret-free HTTP/1 fixture rendering. |
| Fidelity | Legacy/redacted/truncated rows rejected when required data is absent; supplied replacements work; partial/full response hash scopes explicit. |
| Auth | A/B/anonymous with conflicting cookies/headers, expiry, CSRF binding, multiple origins; no credential carryover and no vault values in output. |
| Scope | Excluded paths/hosts, scheme/port changes, redirect escape, CONNECT escape, Host/SNI mismatch, DNS rebinding, IPv6/private/metadata destinations; blocked cases yield zero upstream requests. |
| Writes | Full permission/marker matrix, marker stripping, GraphQL mutation/persisted-operation uncertainty, effective method overrides, configured state-changing GET, uncertain write timeout; no automatic repeat. |
| Diffs | JSON key ordering, volatile fields, ownership canaries, soft-404, login redirects, generic 500, dynamic content, truncation and compressed response limits; no automatic finding promotion. |
| Sandbox network | Raw sockets, `trust_env=False`, cleared proxies, direct IP/IPv6, external DNS/UDP, subprocess clients, access to host loopback; all denied except authorized requests through the proxy relay. |
| Sandbox containment | Host file/vault reads, Unix sockets, namespace changes, descendant spawning, CPU/memory/output floods, wall timeout; only private scratch writable and entire run reaped. |
| Evidence | stdout/errors/URLs/artifacts redacted; traversal/symlink files rejected; policy/source provenance cannot be spoofed; each emitted request has one correlated capture. |
| Persistence | Existing-DB upgrades, repeated migration, old addon insertion defaults, SQLite contention, crash recovery, mission isolation, interrupted writes not resumed. |
| Budgets | Concurrent repeater and sandbox run share program cap; retries/redirects count; cancellation interrupts queued waits; 429 honors Retry-After; no double debit. |
| TASK-14 compatibility | Existing 19 tests plus exact recheck of non-GET/body/header/path variants; missing legacy semantics stay pending; all matrix egress/canary/read-back/restore calls cross shared enforcement and capture once. |
| Cookies/auth mutation | A response Set-Cookie never reaches B/anonymous; slot generation invalidates baselines; invalid/missing auth tests are not reinjected; scoped per-request handles support A/B scripts without exposing secrets. |
| Experiment efficiency | Concurrent same-baseline consumers cause one fetch; different GraphQL/query/tenant cases stay distinct; exhausted/incomplete PENDING rows do not loop; cold vs pooled timings remain labeled. |
| Stateful recovery | Unchanged pre-existing fields never prove mutation; capacity reserved before writes; cancellation/budget exhaustion still attempts permitted cleanup; ETag conflict avoids stale overwrite; failed cleanup blocks subsequent writes. |
| Evidence/concurrency | Sensitive values redacting to the same text remain distinct in trusted comparison; global path/client state cannot bleed between concurrent experiments; immutable evidence survives repeated matrix updates. |
| UX/integration | Capture-to-repeater workflow, baseline diff, cancel, export, bounded events, local-only routing, explicit verification repeat survives duplicate guard. |

Run targeted new tests, existing `tests/test_autorize_engine.py`, `tests/test_proxy_capture.py`, `tests/test_browser_crawler.py`, `tests/test_scope_guard.py`, `tests/test_api_graph.py`, and relevant runner/API/report regressions. Complete the backlog-required `.venv/bin/pytest` suite. Use documented `harness bench --help` options for local benchmark runs; do not invent unsupported flags. Optional infrastructure tests may skip in ordinary developer runs with clear reasons, but sandbox release readiness requires a passing host integration run, not skips.

For the local effectiveness gate, use `tests/lab_auth_app.py` plus dedicated secure/vulnerable PoC fixtures: captured baseline, controlled cross-account object access, secure denial, login/soft-404 decoys, and one authorized stateful read-back sequence. Require every planted positive in this small suite to yield reproducible evidence, zero false finding promotions on secure/decoy fixtures, zero out-of-scope upstream hits, and complete request-to-capture correlation. This is a finite fixture gate, not a universal zero-FP claim.

Record before/after on the same fixtures, host, budgets, and model configuration: verified findings per 100 upstream requests, time to first verified evidence, total requests, baseline reuse, duplicate attempts avoided, sandbox startup time, p50/p95 replay overhead excluding target time and limiter waits, local-model calls/tokens, blocked attempts, peak memory, and reproduction success. Initial performance targets: zero LLM calls on transport/diff, no duplicate baseline fetch in a valid reuse window, and no new capture/auth regression. Establish numeric latency targets from measured baseline runs rather than inventing performance claims. Keep TASK-15 measurements in a separate artifact unless a scoreboard schema migration is explicitly implemented.

## 11. Rollout, downstream contracts, and completion

Roll out replay and sandbox behind separate disabled-by-default feature flags. An enabled TASK-14 integration must route all of that run through shared enforcement, or stop with an explicit unsupported/unavailable error; do not silently fall back to its legacy direct HTTP client after a policy or service failure. Enable sandbox only after doctor verifies venv, isolation backend, cgroup enforcement, proxy policy, and TLS trust with a real smoke fixture. Back up `config.yaml` before implementation changes. Keep additive migrations backward compatible; rollback disables new actions and stops their processes without deleting historical captures or evidence.

Downstream contracts: TASK-16 consumes transport/session/evidence interfaces but supplies its own concurrency transport; TASK-18 consumes correlated egress/capture IDs without automatically authorizing external OAST hosts; TASK-27 consumes immutable manifests, baseline links, and explicit repeat purposes; TASK-28 replaces/extends the budget broker across all emitters; TASK-31 consumes typed mutation and session APIs. Do not preimplement those tasks or expose arbitrary framing as a workaround.

TASK-15 is done when both registered actions work through CLI/orchestration and operator UI, existing missions migrate safely, scope is enforced on actual egress, Python cannot bypass the proxy or access host secrets, request budgets hold across concurrent runs, evidence is reproducible with fresh sessions, release gates pass, docs explain fidelity limitations, and the backlog checkbox is updated in the implementation PR. External bounty submission retains its existing operator approval gate.

## 12. Primary references checked while planning

- [HTTPX proxy configuration](https://www.python-httpx.org/advanced/proxies/) — explicit `proxy` configuration and HTTP/HTTPS proxy routing.
- [mitmproxy options](https://docs.mitmproxy.org/stable/concepts/options/) — verify installed options with `mitmdump --options`; configure the dedicated enforcement profile explicitly.
- [Python resource limits](https://docs.python.org/3/library/resource.html) — Unix rlimit mechanisms; implementation must use features supported by the selected Python/runtime.
- [Linux network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) — network devices, routes, firewall rules, and loopback context are namespace-local.
