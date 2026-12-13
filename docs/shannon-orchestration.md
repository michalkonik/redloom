# Shannon Sub-Harness Orchestration — White-Box Source-to-Live-Exploit Lane (`shannonctl`)

[Shannon](https://github.com/KeygraphHQ/shannon) (AGPL-3.0, KeygraphHQ) is an open-source white-box AI pentester that analyzes source code to map attack paths and executes real exploits inside a Docker + Temporal worker pipeline ("No exploit, no report").

Shannon complements black-box `strix` (`strixctl`) whenever `bounties-hunter` has **both** a live authorized target URL **and** a local source tree (such as a cloned open-source target, self-hosted component, or unpacked frontend `.js.map` sourcemap directory). See also the [Tools & Sub-Harnesses Reference](tools-and-subharnesses.md).

---

## 1. Installation & Prerequisites

Clone, build the CLI/worker, and pre-pull Temporal (also automated by `scripts/provision_tools.sh` and first-run onboarding):

```bash
git clone --depth 1 https://github.com/KeygraphHQ/shannon.git ~/.tools/src/shannon
cd ~/.tools/src/shannon
pnpm install --frozen-lockfile
pnpm build
./shannon --help
./shannon build
docker pull temporalio/temporal:1.10.1
```

Verify with `harness doctor --refresh` that `shannon` reports `READY`.

---

## 2. Detached Control Plane Architecture

Because a Shannon Temporal workflow runs for minutes to hours while harness one-shot tools enforce a `120 s` subprocess timeout, `harness/tools/shannonctl.py` provides a fast (`< 5 s`) detached CLI control plane around Shannon:

```text
shannonctl start <target_url> --repo-path <dir>   # Prechecks + local models.json + 0600 YAML config + detached launch
shannonctl status <target_url>                    # Liveness + Temporal JSON progress + wall-clock cap & teardown
shannonctl collect <target_url>                   # Parse report.json / report.sarif / Markdown -> Tier A + orchestrator leads
shannonctl stop <target_url>                      # `./shannon stop <workspace> --yes` + process-group & container cleanup
```

---

## 3. Local `llama-swap` Routing & Control Behavior (`python3 -m harness.tools.shannonctl`)

- **Strict Local LLM Routing:** `ShannonAdapter` (`role_key = "shannon"`, `is_heavy = True`) bridges `config.yaml`'s `llm.roles.shannon` (`qwen3.8-flash-next-uncensored-2`) into a generated `<run_dir>/models.json` (`api: "openai-completions"`, `compat: {supportsDeveloperRole: false, supportsReasoningEffort: false}`) and sets `SHANNON_AI_MODEL=llama-swap:<model>`, `SHANNON_MAX_CONCURRENCY=1`. Because Shannon executes LLM calls inside its Docker worker container, `127.0.0.1`/`localhost` API base URLs are automatically rewritten to `host.docker.internal` in `models.json`.
- **Fast Model Preflight:** Pass `--validate-model` to `shannonctl start` to verify model resolution and local `llama-swap` connectivity synchronously without launching a full pentest.
- **Prechecks & Graceful Pivot:** Verifies an executable Shannon CLI (`BH_SHANNON_BIN`, default `~/.tools/src/shannon/shannon`), an existing `--repo-path` directory, host RAM via `ResourceGuard` (`BH_SHANNON_SKIP_RESOURCE_GUARD=1` for unit tests), and `docker info` (`BH_SHANNON_REQUIRE_DOCKER=0` for unit tests/CI). Failures return `shannon_skipped` with exit code `0` so the orchestrator pivots cleanly.
- **Mission Context & Secret Safety:** `--auth-config`, `--description`, `--scope-in`, `--scope-out`, `--rules-of-engagement`, `--agentic-sast`, and `--exploit` are merged into `<run_dir>/shannon_config.yaml` with `0600` permissions. Auth credentials are never echoed to stdout JSON or `run.json`.
- **Wall-Clock Cap & Teardown:** On `stop` or wall-clock `timeout`, `shannonctl` invokes `./shannon stop <workspace> --yes`, terminates the launcher process group, and removes any worker containers labeled `shannon.workspace=<workspace>`.

---

## 4. Findings Ingestion, Tier A Verification & Orchestrator Interpretation

`collect` discovers Shannon deliverables (`report.json`, `report.sarif`, and `Security-Assessment-Report.md` fallback), enriches `report.json` findings with exact `file_path:line` anchors from SARIF when available, normalizes `host.docker.internal` back to the logical target origin, deduplicates, and filters strictly to in-scope origins.

To uphold both **Zero LLM Self-Grading** and **Intelligent Orchestration**:
1. **Verified Exploits (`candidate_findings` → Tier A `shannon_exploit_verified`):** Only findings with `status == "exploited"`, non-info severity, traceable `shannon_run_id`, concrete live request proof (`>= 12` chars), and proof summary (`>= 40` chars) are promoted to Tier A by `DeterministicVerifier.verify_candidate()`.
2. **Interpretive Leads (`signals.shannon_analysis_leads` & `signals.shannon_executive_summary`):** Analysis-only (`exploit=false`), partial, or `blocked_by_constraints` findings — along with their `file_path`, `line`, `sink`, `endpoint`, and `status` — are preserved in `signals` rather than discarded or falsely marked verified. This gives the orchestrator full space to interpret *why* a sink wasn't exploited yet and chain targeted follow-ups (`auth_fuzz`, `sqlmap`, `strix`, or `http_probe`).

---

## 5. Local-Model Configuration & Limits

```bash
export SHANNON_AI_BASE_URL="http://host.docker.internal:8080/v1"
export SHANNON_AI_MODEL="llama-swap:qwen3.8-flash-next-uncensored-2"
export SHANNON_AI_API_KEY="dummy"
export SHANNON_MAX_CONCURRENCY="1"
```

- Keep `SHANNON_MAX_CONCURRENCY=1` on local multi-GPU rigs so Shannon's parallel agents do not saturate `llama-swap` slots.
- For loopback target services tested from Dockerized Shannon, bind the test app to an interface reachable from `host.docker.internal` (e.g., `0.0.0.0` or `docker0` bridge) rather than `127.0.0.1` only.
