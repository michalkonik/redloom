# Strix Sub-Harness Orchestration — Deep-Exploitation Lane (`strixctl`)

[Strix](https://github.com/usestrix/strix) (Apache-2.0) is an open-source agentic pentester in which a team of LLM agents runs recon and exploitation tools inside a Docker sandbox and emits structured findings.

Strix complements the built-in Tier-1 and Tier-2 probes by handling multi-step exploitation chains (injection, XSS/SSRF, race conditions, and browser-driven business flows) that require a live browser and proxy inside an autonomous sub-agent loop. See also the [Tools & Sub-Harnesses Reference](tools-and-subharnesses.md).

---

## 1. Detached Control Plane Architecture

Because a Strix scan runs for minutes to hours while one-shot harness tools enforce a `120 s` subprocess timeout, `harness/tools/strixctl.py` provides a fast (sub-5 s) control plane around a detached Strix process group. The planner interleaves control calls across iterations of the deep-iterative loop:

```text
strixctl start <target>    # precheck + spawn detached: strix -n -t <url> --scan-mode ...
strixctl status <target>   # liveness + wall-clock cap (kills process group past cap)
strixctl collect <target>  # ingest strix_runs/** JSON -> candidate_findings
strixctl stop <target>     # kill process group, mark stopped
```

---

## 2. Control Tool Behavior (`python3 -m harness.tools.strixctl`)

- **Prechecks:** Verifies the Strix binary (`BH_STRIX_BIN`, default `~/.venvs/strix/bin/strix`) and `docker info` (`BH_STRIX_REQUIRE_DOCKER=0` skips Docker check for tests/CI). On failure, returns a `strix_skipped` signal with exit code `0` so the campaign moves smoothly to other probes.
- **One Concurrent Run per Origin:** A second `start` while a scan is active returns `strix_already_running` instead of spawning duplicate teams.
- **Persistent State:** Writes `<state-dir>/<sha256(origin)[:12]>/run-<id>/run.json` (`pid`, `pgid`, `deadline`, `argv`, and final `exit_code`), surviving harness restarts. State dir defaults to `/tmp/bh-strix-state` (`BH_STRIX_STATE_DIR`).
- **Wall-Clock Enforcement:** `--wall-clock` (default `1500 s`) is enforced by `status` and `collect` via `os.killpg` (`SIGTERM` → `SIGKILL`) to prevent orphaned agent teams.
- **Exit Code Classification:** Strix exit codes `0` (clean) and `2` (findings) both indicate `completed`; an exit code `2` under `30 s` with no `strix_runs` artifacts is disambiguated as `failed` (CLI argument error).
- **Local LLM Routing:** `start` applies local `llama-swap` defaults via `setdefault` (`LLM_API_BASE=http://127.0.0.1:8080/v1`, `STRIX_LLM=openai/qwen3.8-flash-next-uncensored`, `LLM_API_KEY=dummy`) so operator overrides still win and no cloud API key is ever required.

---

## 3. Findings Ingestion & Tier A Verification

`collect` parses `strix_runs/**.json` under the run directory. A finding is emitted as a Tier A `strix_poc_validated` candidate only when it includes **all** of:
- title and non-informational severity;
- affected URL matching the run's origin;
- `strix_run_id` traceability;
- concrete PoC reference (`poc` / `proof` / `http_request` / `curl`, `>= 12` chars);
- proof summary (`>= 40` chars).

Findings without full inline PoC evidence remain in `signals.strix_raw_sample` (capped at 50 items) for planner reasoning without polluting verified reports. `DeterministicVerifier.verify_candidate()` enforces the same criteria independently.

---

## 4. Planner Routing & Risk Model

- **Layer & Coverage Area:** Registered as `StrixCtlAdapter` (`harness/adapters/strix.py`) on layer `deep_exploit` and coverage area `deep-exploitation` (priority 76, included in `WEB_LAYERS`).
- **Spend Discipline:** The planner starts **one** detached Strix run when built-in probes surface a lead or an area stagnates, polls `status` on subsequent waves, escalates to `--scan-mode standard --max-turns 120 --skills idor,mass_assignment` on Tier 2, and finishes with `collect`.
- **Risk Gating:** `start` is `RiskLevel.INTRUSIVE` (actively attacks via browser/proxy and is gated by `ScopeGuard` / `ApprovalGate`); `status`, `collect`, and `stop` are `RiskLevel.LOW`.

---

## 5. Local-Model Configuration & Limits

```bash
export LLM_API_BASE="http://127.0.0.1:8080/v1"
export STRIX_LLM="openai/qwen3.8-flash-next-uncensored"
export LLM_API_KEY="dummy"
```

- Local models bill USD 0 in Strix's tracker, so control spend with `--max-turns` and `--wall-clock` rather than `--max-budget`.
- Requires a running Docker daemon and Docker group membership; otherwise the lane self-disables cleanly via `strix_skipped`.
- Findings whose PoC exists only as an internal Strix file reference without inline text are retained as raw signals rather than promoted to Tier A.
