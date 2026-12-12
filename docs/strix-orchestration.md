# Strix orchestration — deep-exploitation lane (`strixctl`)

Strix (<https://github.com/usestrix/strix>, Apache-2.0) is an open-source agentic
pentester: a team of LLM agents runs recon/exploit tools inside a Docker sandbox
and emits structured findings. Cairn (Gambit Security) was evaluated and is
proprietary — no public CLI — so only Strix is orchestrated here.

Strix fills the gap the built-in Tier-1/Tier-2 probes do not cover: multi-step
exploitation chains (injection, XSS/SSRF, race conditions, browser-driven
business flows) that need an agent loop with a live browser and proxy.

## Why an orchestrator instead of a direct adapter

A Strix scan takes minutes-to-hours; the harness tool contract kills any
one-shot subprocess at 120 s. The legacy `SubHarnessAdapter("strix")` therefore
always died mid-scan. `harness/tools/strixctl.py` is a fast (sub-5 s) control
plane around a detached scan; the planner interleaves control calls across
iterations of the deep-iterative loop:

```
strixctl start <target>    # precheck + spawn detached: strix -n -t <url> --scan-mode ... (no -r: real strix maps -r to --resume and rejects it with -t)
strixctl status <target>   # liveness + wall-clock cap (kills process group past cap)
strixctl collect <target>  # ingest strix_runs/** JSON -> candidate_findings
strixctl stop <target>     # kill process group, mark stopped
```

## Control tool (`python3 -m harness.tools.strixctl`)

- **Prechecks**: strix binary present (`BH_STRIX_BIN`, default
  `~/.venvs/strix/bin/strix`) and `docker info` OK (`BH_STRIX_REQUIRE_DOCKER=0`
  skips for pilots/CI). Failure -> `strix_skipped` signal, exit 0: the loop just
  picks another probe (same efficiency gate as every other lane).
- **One concurrent run per origin**: a second `start` while running returns
  `strix_already_running`, never a double scan.
- **State**: `<state-dir>/<sha256(origin)[:12]>/run-<id>/run.json` (0644 dir,
  pid/pgid/deadline/argv). The spawned wrapper writes `exit_code` as its final
  act, so `status`/`collect` survive harness restarts. State dir:
  `BH_STRIX_STATE_DIR` or `/tmp/bh-strix-state`.
- **Wall-clock cap**: `--wall-clock` (default 1500 s) is enforced by
  `status`/`collect` via `os.killpg(SIGTERM->SIGKILL)` — no orphaned agent teams.
- **Exit codes**: Strix's 0 (clean) and 2 (findings) both mean *completed*;
  anything else is `failed`.
- **Secrets**: never appear in tool output. `start` pins the child env to the
  local router via `setdefault` (`LLM_API_BASE=http://127.0.0.1:8080/v1`,
  `STRIX_LLM=openai/qwen3.8-flash-next-uncensored`, `LLM_API_KEY=dummy`) so an
  operator-set provider still wins and no paid key is ever required.

## Findings ingestion and verification

`collect` parses `strix_runs/**.json` under the run dir. A finding becomes a
`strix_poc_validated` TIER_A candidate only when it ships **all** of: a title,
a known severity, an affected URL on the run's origin, a non-trivial PoC
reference (`poc`/`proof`/`http_request`/`curl` field, ≥ 12 chars) and a ≥ 40-char
proof summary. Everything else stays in `signals.strix_raw_sample` (max 50
items) for the planner to reason over — never in the report.
`DeterministicVerifier.verify_candidate` additionally drops INFO severity and
anything missing the `strix_run_id` traceability field.

## Planner routing (spend Strix where cheap probes stop)

- New layer `deep_exploit`, coverage area `deep-exploitation` (weight 76),
  added to `WEB_LAYERS` so URL findings deepen it.
- The planner LLM guidance says: start **one** detached Strix run only when
  built-in probes produced a lead or an area has stalled twice; poll `status`
  on later waves; finish with `collect`. A pending run means re-check status,
  never re-start. Tier 2 genealogy entry escalates to
  `--scan-mode standard --max-turns 120 --skills idor,mass_assignment` after a
  lead is found.
- `start` is `RiskLevel.INTRUSIVE` (the agent team actively attacks, including
  a real browser); `status/stop/collect` are LOW (file reads / signals).

## Local-model configuration

Strix points at the rig router via env — `start` applies these defaults
itself (set them before launch to override):

```bash
export LLM_API_BASE="http://127.0.0.1:8080/v1"   # OpenAI-compatible router
export STRIX_LLM="openai/qwen3.8-flash-next-uncensored"
export LLM_API_KEY="dummy"                        # router needs no key
```

Strix's own docs warn that small models often emit malformed tool calls; if a
run dies early (`status` -> `failed` with tool-call errors in `strix.err`),
switch `STRIX_LLM` to the larger router model. Budget note: local models bill
USD 0 in Strix's tracker, so use `--max-turns` and the harness `--wall-clock`
as the real caps, not `--max-budget`.

## Limits / not covered

- Cairn: proprietary, not orchestrated.
- Strix needs the Docker daemon running and the user in the `docker` group;
  otherwise the lane self-disables via `strix_skipped`.
- Findings whose PoC lives only as a Strix-internal reference (no inline text)
  are kept as raw signals, not TIER_A.
- pid/pgid are validated via `/proc` liveness but a harness restart long after
  a scan died could theoretically see pid reuse; the wall-clock cap bounds the
  damage of a misread liveness to one status poll.
- Exit-code disambiguation: Strix and argparse both exit 2; exit 2 under 30 s
  without `strix_runs` artifacts is classified `failed`, never `completed`.
