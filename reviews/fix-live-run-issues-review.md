# Review: `fix/live-run-issues` @ 99b990d (PR-prep)

Reviewed 2026-12-14 by team-reviewer. Commit `99b990d` on top of `a4ace1d`
(10 files, +529/−13). Note: local `main` (77e6f9f) is stale; the effective diff is
`git show 99b990d` / `origin/main..fix/live-run-issues`. No files were modified by this review.

## Verdict

**No Critical findings. 1 Major, 6 Minor.** The six intended behaviors are implemented
and verified (details below); the Major is that one of the headline claims — browser-crawler
detection of the Allegro block page — is very likely inert as written.

All targeted suites pass on the branch (Python 3.14, /tmp/redloom-venv):
`tests/test_live_run_fixes.py` + `tests/test_ratchet_and_rehearsal.py` (11 passed),
`test_scope_guard, test_offensive_mode, test_stability_regressions, test_observability_logging_levels,
test_session_audit_bounty_routing_and_tools` (60 passed),
`test_phase1_tool_adapters, test_event_log_and_diagnostics, test_smart_chat_bounty_routing,
test_qwen38_ux_socratic_interview, test_hexstrike_bridge, test_http_repeater, test_strix_orchestration`
(71 passed, 3 skipped). No stealth-behavior regression in test_ratchet_and_rehearsal.py.

## Findings

### Major

**M1. Browser-crawler "you have been blocked" marker can never match page body text**
- `harness/adapters/browser.py:180-186`, evidence chain in `harness/tools/_playwright_worker.py:301-352`
- The new marker is matched against `blob = json.dumps({"scripts": scripts, "xhrs": xhrs, "a11y": a11y})`.
  `scripts` are script URLs and `xhrs` are request records; `_summarize_a11y_tree` (both the
  Playwright branch and the DOM fallback) keeps only **role counts** and up to 40 **interactive
  element names** (button/link/tab/menuitem/textbox). Page titles, headings and paragraph text
  are never captured. The Allegro block page shows "You have been blocked" as heading/body text,
  so the marker matches only if that phrase happens to be a link/button name or appear in a
  script/XHR URL — unlikely. The commit's claim that the block page "is now detected ... by the
  browser crawler" is therefore not reliably delivered (the `http_probe` path works, because
  `web.py` matches `signals["title"]` extracted from `<title>` — `harness/tools/http_probe.py:86`,
  `harness/adapters/web.py:430-457`). No test covers the browser path for this marker.
- Suggested fix: capture `page.title()` (and optionally a ~300-char visible-text excerpt) into
  the crawl output (e.g. `visited_urls` entries or a new `page_titles` field) and include it in
  the WAF blob; add a parse_output unit test feeding a synthetic block-page payload.

### Minor

**m2. Synthetic skip results (WAF cooldown / TOOL_UNAVAILABLE) consume real mission budget and count as executed tries**
- `harness/core/runner.py:305-357` (both early returns use `special_status=None` / `"TOOL_UNAVAILABLE"`),
  `harness/core/orchestrator.py:1445-1500` (falls into the full ratchet path; there is no
  `if special == "TOOL_UNAVAILABLE"` branch — only SCOPE_BLOCKED:1363, DUPLICATE_TRY:1389, DEFERRED_RAM:1431),
  `harness/core/orchestrator.py:1479` (`iterations_counted += 1`), `:1490-1496` (`coverage.register_try`),
  `:1648-1653` (`global_zero_signal_streak += 1` on DISCARD).
- Classification itself is consistent: cooldown skips are classified `WAF_OR_RATE_LIMITED`
  (learner.py:58-59) — the same outcome a real WAF hit produced before this change, so stagnation
  counting is not *distorted in kind*. But the skips execute instantly: each planner re-proposal
  of a cooled-down/missing tool costs one hypothesis attempt (→ premature EXHAUSTED via
  max_attempts), one counted mission iteration (against max_iterations and the
  min_iterations/stagnation-escalation floor of #57), one phantom coverage try per layer/tier,
  and repeats `record_try` rows with the same `command_hash` (they also become `find_try_by_hash`
  targets and `tools_blocked` diagnostics feed, learner.py:345). Unlike DUPLICATE_TRY, which the
  orchestrator short-circuits without counting an iteration.
- Suggested fix: give the cooldown skip its own special_status (e.g. `WAF_COOLDOWN`) and a slim
  orchestrator branch mirroring DUPLICATE_TRY (lesson + attempt bump, no counted iteration /
  coverage try / duplicate-hash try row), or tag `signals["synthetic_skip"]=true` and exclude
  such results from `iterations_counted` and `coverage.register_try`. Same for TOOL_UNAVAILABLE
  fast-skips.

**m3. WAF-hit counter is "total", not "consecutive"**
- `harness/core/runner.py:510-531`: `_waf_hits` is reset only on a fully clean verdict
  (`elif not parsed.error_kind`). TIMEOUT / SYNTAX_ERR / AUTH_REQUIRED / SCOPE results leave the
  counter, so three RATE_LIMITED verdicts scattered across a mission trip the 300s cooldown,
  contradicting the docstring/commit message ("consecutive"). Suggested fix: reset on any
  non-RATE_LIMITED attempt result, or store the last verdict kind per key and reset when it differs.

**m4. Per-target stealth override can persist for the rest of the mission with no retry traffic**
- `harness/policy/scope_guard.py:389-396`, cleared only at `harness/core/runner.py:529-531` when
  some tool later returns a clean verdict for that host. If the harness pivots away and never
  revisits the host, 0.5 rps remains armed on that host (contained to the mission's ScopeGuard;
  harmless but silent — the limiter's `rate` property and any diagnostics still report the
  default). Also note (pre-existing bucket semantics): a freshly-throttled host still passes a
  full burst before pacing engages. Suggested fix: surface `_key_rates` in diagnostics or clear
  stale overrides on wave escalation.

**m5. LLM ledger mission_id fix is partial**
- `harness/llm/router.py:446-452` (`LLM_REFUSAL_FALLBACK`) and `:495-503` (`LLM_MALFORMED_JSON`)
  still log without `mission_id`, while `LLM_DECISION` (:569) and `LLM_TRUNCATED_RETRY` (:488) now
  carry it. These are exactly the events you want attributable when mining the ledger for
  malformed/truncated decisions. Suggested fix: pass `mission_id=current_mission_id.get()` there too.

**m6. Truncation-retry accounting edge cases**
- `harness/llm/router.py:483-484`: (a) `usage = data.get("usage")` *replaces* the first call's
  usage, so `LLM_DECISION` under-reports tokens for retried decisions (cost ledger skew);
  (b) `parsed = self.extract_json(content) or self.extract_json(reasoning)` treats valid-but-falsy
  JSON (`{}`, `[]`) as failure, which now (condition widened to any `parsed is None` + `length`)
  can trigger an unnecessary retry / spurious `LLM_MALFORMED_JSON` (pre-existing pattern at :469,
  widened blast radius). Suggested fix: sum usage across attempts; use an explicit `is None` check.

**m7. `set_mission_context` never reset at end of `run()`**
- `harness/core/orchestrator.py:601`. Safe today: every mission runs in its own
  `asyncio.create_task` (`harness/server/app.py:1342`; `set` inside a task is confined to that
  task's copied context, so concurrent missions are isolated and contextvars propagate correctly
  through `asyncio.run`, `create_task`, and `asyncio.to_thread`). But if `run()` is ever awaited
  inline in a long-lived task, later non-mission LLM calls in that context would be tagged with
  the stale mission id. Suggested fix: wrap the body in try/finally resetting to `""`.

### Note (not a defect of this commit)

- UA compliance completeness: only the built-in `http_probe` honors `REDLOOM_USER_AGENT`
  (`harness/tools/http_probe.py:51`; subprocess env inheritance verified via
  `harness/adapters/web.py:393-395` `dict(os.environ)`). In-process senders
  (`harness/policy/http_egress.py`, replay/poc sandbox) set no User-Agent and still go out as
  `python-httpx/...`. For programs mandating a signature UA, follow up there.

## Intended behaviors verified

1. **Per-target stealth pacing** — `TokenBucketRateLimiter.set_rate(rate, key=…)` +
   `clear_key_rate` + `ScopeGuard.apply_stealth_rate/clear_stealth_rate`
   (scope_guard.py:135-155, 389-396); global `_rate` untouched when key is given; runner applies
   on stealth switch (runner.py:587) and clears on clean verdict (runner.py:529-531). Key
   alignment verified: `acquire` key is `decision.normalized_target` = host
   (scope_guard.py:561, 471-473; `_extract_host` lowercases) and `apply_stealth_rate` keys on the
   same `_extract_host(target)` — they match. Test `test_stealth_rate_is_per_target` passes.
   **Thread-safety: OK** — all `_key_rates` reads/writes occur under the existing
   `threading.Lock` inside `acquire`/`set_rate`/`clear_key_rate`; no new lock-free shared state.
2. **WAF cooldown** — 3 hits → 300 s gate at the very top of `execute` (runner.py:305-334);
   exempt set exactly `{auth_fuzz, http_replay, poc_sandbox_exec, session_vault}`
   (runner.py:49); ternary precedence correct; counter not bumped by the skip itself; cooldown
   cannot be re-triggered mid-window (`deadline <= now` guard). Interaction: the gate precedes
   scope/duplicate/RAM checks — no execution ⇒ no scope/rate side effects; `last_hash` computed
   identically (the pre-loop computation duplicates the existing loop-top one — harmless);
   after window expiry an identical command falls into the pre-existing DUPLICATE_TRY path.
   Budget side effects: see m2.
3. **Missing binary** — detection (runner.py:463-491) matches our `FileNotFoundError` path
   (`_exec_subprocess` returns `(127, "", "Binary not found: …")`, runner.py:216-217) and
   case-insensitive "command not found" wrappers, with the empty-stdout guard; placement precedes
   `parse_output`, so no TOOL_CRASH is emitted. Registered per tool name (host-wide binary ⇒
   correct scope), fast-skip returns rc=127/TOOL_UNAVAILABLE, learner maps to SYNTAX_OR_ENV_ERR
   (learner.py:66-67). `http_replay`/`poc_sandbox_exec` in-process exec can't return 127, so the
   check can't misfire there.
4. **LLM ledger + truncation retry** — ContextVar default `""`, `LLM_DECISION`/`LLM_TRUNCATED_RETRY`
   carry `current_mission_id.get()`; retry now fires for any `parsed is None` with
   `finish_reason=="length"` (mid-JSON included), once, with `max(effective*2, 2048)` tokens,
   thinking disabled, schema relaxed to plain-JSON prompt (per code comment). Both directions
   covered by tests; see m5–m7 for residuals.
5. **Scope guard payload flags** — all eight flags handled incl. `--flag=value` form; `prev_arg`
   updated before `continue` so only the flag value is skipped and subsequent bare URLs are still
   checked (`--payload=https://x` was never scanned before or after, since scan requires the arg
   to start with `http`). Residual FP→FN trade-off: tools that genuinely fetch the value of
   `--input`/`--query`/`--param` now escape the embedded-URL check (low risk; no such adapter in
   the registry passes a fetch-URL via these flags).
6. **http_probe UA** — env read at probe time, default preserved when unset, custom `-H`
   headers still override; verified by test and by env-inheritance trace.

## Checks performed / limits of this review

- Read the full commit diff and the surrounding context of every changed hunk; traced
  runner→orchestrator→learner→store control flow for both new early-return paths, and
  router→event_log paths for the ledger changes.
- Ran all targeted test suites listed above on the branch; all green.
- Not verified empirically: behavior against the live Allegro block page (no network run), the
  actual Allegro block-page DOM/title shape (basis of M1), and Kali-tool stderr wording for the
  "command not found" branch. M1 rests on code-reading evidence shown above.
