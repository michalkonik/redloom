# Strix Sub-Harness Orchestration — Deep-Exploitation Lane (`strixctl`)

[Strix](https://github.com/usestrix/strix) (Apache-2.0) is an open-source multi-agent pentester in which a team of LLM agents runs recon and exploitation tools inside a Docker sandbox (`ghcr.io/usestrix/strix-sandbox:1.4.2`) and emits structured vulnerability reports.

Strix complements the built-in Tier-1 and Tier-2 probes by handling multi-step exploitation chains (injection, XSS/SSRF, race conditions, and browser-driven business flows) that require a live browser and proxy inside an autonomous sub-agent loop. See also the [Tools & Sub-Harnesses Reference](tools-and-subharnesses.md).

---

## 1. Installation & Prerequisites

Install `strix-agent` in an isolated Python 3.12 virtualenv and pre-pull its Docker sandbox image (also automated by `scripts/provision_tools.sh` and first-run onboarding):

```bash
uv venv --python 3.12 ~/.tools/venvs/strix
uv pip install --python ~/.tools/venvs/strix/bin/python strix-agent
~/.tools/venvs/strix/bin/strix --help
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
```

Verify with `harness doctor --refresh` that `strix` reports `READY`.

---

## 2. Detached Control Plane Architecture

Because a Strix scan runs for minutes to hours while one-shot harness tools enforce a `120 s` subprocess timeout, `harness/tools/strixctl.py` provides a fast (sub-5 s) detached CLI control plane around a Strix process group. The planner interleaves control calls across iterations of the deep-iterative loop:

```text
strixctl start <target>    # ResourceGuard + Docker precheck, compose 0600 instruction file, spawn detached
strixctl status <target>   # liveness + wall-clock cap (kills process group + labeled Docker containers)
strixctl collect <target>  # ingest strix_runs/**/vulnerabilities.json -> Tier A candidate_findings
strixctl stop <target>     # kill process group, remove labeled Docker containers, mark stopped
```

---

## 3. Control Tool Behavior (`python3 -m harness.tools.strixctl`)

- **Prechecks:** Verifies an executable Strix binary (`BH_STRIX_BIN`, default `~/.tools/venvs/strix/bin/strix`), checks host RAM via `ResourceGuard` (`BH_STRIX_SKIP_RESOURCE_GUARD=1` for unit tests), and checks `docker info` (`BH_STRIX_REQUIRE_DOCKER=0` for unit tests/CI). On failure, returns a `strix_skipped` signal with exit code `0` so the campaign pivots cleanly.
- **One Concurrent Run per Origin:** A second `start` while a scan is active returns `strix_already_running` instead of spawning duplicate teams.
- **Mission Context & Secret Safety:** `--brief-summary`, `--scope-in`, `--scope-out`, `--instruction`, `--instruction-file`, `--session-header`, and `--session-file` are composed into `<run_dir>/strix_instruction.md` with `0600` permissions and passed via `--instruction-file`. Session headers/cookies are never echoed to stdout JSON or `run.json`.
- **Docker Container Lifecycle & Memory Limits:** Every run sets `STRIX_RUN_ID=<run_id>` and `STRIX_SANDBOX_MEM_LIMIT` (`--mem-limit`, default `4g`). On `stop` or wall-clock `timeout`, `strixctl` terminates the process group and force-removes any container matching `label=strix-run-id=<run_id>`.
- **Local Benchmark Network Support:** Pass `--sandbox-network <network>` (or `STRIX_DOCKER_SANDBOX_NETWORK`, e.g. `bh-bench-net`) when testing loopback Docker benchmark containers while keeping published host ports strictly bound to `127.0.0.1`.
- **Local LLM Routing:** `StrixCtlAdapter` (`role_key = "strix"`, `is_heavy = True`) routes Strix strictly to local `llama-swap` (`LLM_API_BASE=http://127.0.0.1:8080/v1`, `STRIX_LLM=openai/qwen3.8-flash-next-uncensored-2`, `STRIX_API_TYPE=chat_completions`) with zero cloud API calls.

---

## 4. Findings Ingestion & Tier A Verification

`collect` prioritizes Strix 1.8.0's `strix_runs/**/vulnerabilities.json` (with fallback to other `strix_runs/**/*.json` files), deduplicates by `(title, affected_asset)`, resolves relative `endpoint` paths against the scanned origin, strips markdown fences from `poc_script_code`, extracts real `cve`/`cwe`, `method`, `impact`, `remediation`, and `reproducible_command`, and filters strictly to in-scope origins.

A finding is emitted as a Tier A `strix_poc_validated` candidate only when it includes **all** of:
- title and valid severity;
- affected URL matching the run's origin;
- `strix_run_id` traceability;
- concrete PoC reference (`poc_script_code` / `poc_description` / `curl` / `proof`, `>= 12` chars);
- proof summary (`>= 40` chars).

Findings without full inline PoC evidence remain in `signals.strix_raw_sample` (capped at 50 items) for planner reasoning without polluting verified reports. `DeterministicVerifier.verify_candidate()` enforces the same criteria independently.

---

## 5. Local-Model Configuration & Limits

```bash
export LLM_API_BASE="http://127.0.0.1:8080/v1"
export STRIX_LLM="openai/qwen3.8-flash-next-uncensored-2"
export LLM_API_KEY="local-llama-swap"
export STRIX_API_TYPE="chat_completions"
```

- Local models bill USD 0 in Strix's tracker, so control spend with `--max-turns` and `--wall-clock` rather than `--max-budget`.
- Requires a running Docker daemon and Docker group membership; otherwise the lane self-disables cleanly via `strix_skipped`.
