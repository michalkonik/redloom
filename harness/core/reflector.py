"""Periodic LLM Self-Reflection & Log Audit for the RedLoom Orchestrator.

Instead of blindly executing deterministic retry loops when tools hit WAF challenges,
missing sessions, invalid flags, or irrelevant targets, ``MissionReflector`` periodically
(and on anomaly spikes) feeds the orchestrator LLM a compact digest of recent tries,
actual artifact log excerpts, session/traffic/API-graph state, and active hypotheses.

The LLM critically evaluates whether the mission is making real progress toward the
bounty reward and outputs concrete course corrections:
- ``tools_to_avoid`` -> persisted as ``TOOL_AVOID`` constraints
- ``hypotheses_to_drop`` -> marked ``DISCARDED``
- ``new_hypotheses`` -> queued at high priority
- ``strategic_lessons`` -> written to mission memory
- ``operator_question`` -> surfaced in chat when human action (e.g. WAF login / session
  import) is genuinely required
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from harness.core.memory import MissionStore
from harness.core.redaction import redact_secrets_in_text
from harness.llm.router import LlamaSwapRouter

_MANUAL_ONLY_HYP_RE = re.compile(
    r"\bmanual\s+(?:session\s+import|login|credential\s+verification|browser\s+login|operator\s+action)\b"
    r"|\bvia\s+operator\b",
    re.IGNORECASE,
)


def _title_tokens(title: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]{3,}", title.lower()) if t not in {"the", "and", "for", "with", "via", "from"}}


def _is_near_duplicate_title(candidate: str, existing_titles: set[str]) -> bool:
    cand_low = candidate.strip().lower()
    if not cand_low or cand_low in existing_titles:
        return True
    cand_toks = _title_tokens(cand_low)
    if not cand_toks:
        return False
    for ex in existing_titles:
        ex_toks = _title_tokens(ex)
        if not ex_toks:
            continue
        inter = len(cand_toks & ex_toks)
        union = len(cand_toks | ex_toks)
        if union > 0 and (inter / union) >= 0.55:
            return True
    return False


REFLECTION_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "is_productive": {"type": "boolean"},
        "assessment": {"type": "string"},
        "issues_detected": {"type": "array", "items": {"type": "string"}},
        "tools_to_avoid": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["tool", "reason"],
            },
        },
        "hypotheses_to_drop": {"type": "array", "items": {"type": "integer"}},
        "new_hypotheses": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "title": {"type": "string"},
                    "layer": {"type": "string"},
                    "component": {"type": "string"},
                    "priority": {"type": "number"},
                    "rationale": {"type": "string"},
                },
                "required": ["title", "layer", "rationale"],
            },
        },
        "strategic_lessons": {"type": "array", "items": {"type": "string"}},
        "operator_question": {"type": "string"},
    },
    "required": ["is_productive", "assessment", "issues_detected", "strategic_lessons"],
}


@dataclass
class ReflectionReport:
    step_num: int
    trigger_reason: str
    is_productive: bool = True
    assessment: str = ""
    issues_detected: list[str] = field(default_factory=list)
    tools_blocked: list[str] = field(default_factory=list)
    hypotheses_dropped: list[int] = field(default_factory=list)
    hypotheses_added: list[int] = field(default_factory=list)
    lessons_added: list[str] = field(default_factory=list)
    operator_question: str = ""
    used_llm: bool = False

    def to_chat_markdown(self) -> str:
        status = "On track" if self.is_productive else "Course-correcting"
        lines = [f"**Self-Reflection Audit (step {self.step_num} — {status})**", ""]
        if self.assessment:
            lines.append(self.assessment.strip())
        if self.issues_detected:
            lines.append("")
            lines.append("**Issues spotted in logs:**")
            for issue in self.issues_detected[:5]:
                lines.append(f"- {issue}")
        actions: list[str] = []
        if self.tools_blocked:
            actions.append(f"paused tools: {', '.join(f'`{t}`' for t in self.tools_blocked)}")
        if self.hypotheses_dropped:
            actions.append(f"dropped hypotheses: {', '.join(f'#{h}' for h in self.hypotheses_dropped)}")
        if self.hypotheses_added:
            actions.append(f"queued smarter hypotheses: {', '.join(f'#{h}' for h in self.hypotheses_added)}")
        if actions:
            lines.append("")
            lines.append("**Adjustments applied:** " + "; ".join(actions) + ".")
        if self.operator_question:
            lines.append("")
            lines.append(f"**Operator input needed:** {self.operator_question.strip()}")
        return "\n".join(lines)


def _read_artifact_excerpt(artifact_path: str, max_chars: int = 340) -> str:
    if not artifact_path:
        return ""
    p = Path(artifact_path)
    if not p.is_file():
        return ""
    try:
        text = p.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""
    # Strip header line and collapse excessive whitespace so the LLM sees the meat of the log.
    body = re.sub(r"^# tool=.*\n", "", text, count=1).strip()
    body = re.sub(r"\s+", " ", body)
    return body[:max_chars]


class MissionReflector:
    """Audits recent mission logs, events, and plan progress and applies course corrections."""

    def __init__(
        self,
        store: MissionStore,
        router: LlamaSwapRouter | None = None,
        *,
        window_tries: int = 10,
    ) -> None:
        self.store = store
        self.router = router
        self.window_tries = max(4, int(window_tries))
        self._asked_operator_keys: set[str] = set()
        self._last_reflection_step: int = 0
        self._consecutive_unproductive: int = 0

    def should_reflect(
        self,
        *,
        mission_id: str,
        step_num: int,
        interval_tries: int = 6,
    ) -> tuple[bool, str]:
        """Decide whether to trigger a reflection audit now (periodic or anomaly-driven)."""
        if step_num <= self._last_reflection_step:
            return False, ""
        tries = self.store.list_tries(mission_id)
        if len(tries) < 3:
            return False, ""

        # Back off reflection frequency when consecutive audits find the same unrecoverable stall
        backoff = min(4, 1 + self._consecutive_unproductive)
        effective_interval = interval_tries * backoff if interval_tries > 0 else 0
        min_anomaly_gap = 3 * backoff

        # Periodic reflection every N steps (scaled by backoff)
        if effective_interval > 0 and (step_num - self._last_reflection_step) >= effective_interval:
            return True, f"periodic audit (every {effective_interval} steps)"

        # Anomaly-driven early reflection (only inspect tries AFTER the last reflection so
        # a single discard streak cannot re-trigger every 3 steps on stale history).
        if (step_num - self._last_reflection_step) >= min_anomaly_gap:
            since_last = [t for t in tries if int(t.get("step_num") or 0) > self._last_reflection_step]
            recent = since_last[-4:]
            outcomes = [str(t.get("outcome_class") or "") for t in recent]
            decisions = [str(t.get("ratchet_decision") or "") for t in recent]
            exit_codes = [int(t.get("exit_code") or 0) for t in recent]

            if sum(1 for o in outcomes if o == "AUTH_REQUIRED") >= 2:
                return True, "repeated AUTH_REQUIRED outcomes"
            if sum(1 for o in outcomes if o == "WAF_OR_RATE_LIMITED") >= 3:
                return True, "repeated WAF/rate-limit blocks"
            if sum(1 for rc in exit_codes if rc != 0) >= 3:
                return True, "repeated non-zero tool crashes"
            if len(decisions) >= 4 and all(d == "DISCARD" for d in decisions):
                return True, "4 consecutive DISCARD tries"

        return False, ""

    def _build_audit_digest(
        self,
        *,
        mission_id: str,
        target: str,
        bounty_goal: str,
        operator_prompt: str,
    ) -> dict[str, Any]:
        tries = self.store.list_tries(mission_id)
        recent = tries[-self.window_tries :]
        recent_rows: list[dict[str, Any]] = []
        for t in recent:
            recent_rows.append(
                {
                    "step": t.get("step_num"),
                    "tool": t.get("tool_name"),
                    "args": t.get("args_json"),
                    "rc": t.get("exit_code"),
                    "dur_s": round(float(t.get("duration_s") or 0.0), 2),
                    "outcome": t.get("outcome_class"),
                    "decision": t.get("ratchet_decision"),
                    "lesson": str(t.get("lesson_learned") or "")[:180],
                    "log_excerpt": _read_artifact_excerpt(str(t.get("artifact_path") or "")),
                }
            )

        hyps = self.store.list_hypotheses(mission_id)
        active_hyps = [
            {
                "id": h["id"],
                "status": h["status"],
                "layer": h["layer"],
                "priority": h["priority"],
                "attempts": h["attempts"],
                "title": str(h["title"])[:100],
            }
            for h in hyps
            if h.get("status") in ("PENDING", "ACTIVE")
        ][:15]

        constraints = self.store.list_constraints(mission_id, scope_key="*")
        sessions = self.store.list_session_vault_refs(mission_id) if hasattr(self.store, "list_session_vault_refs") else []
        api_eps = self.store.list_api_endpoints(mission_id) if hasattr(self.store, "list_api_endpoints") else []
        findings = self.store.list_findings(mission_id)

        keep_count = sum(1 for t in tries if t.get("ratchet_decision") == "KEEP")
        discard_count = len(tries) - keep_count

        return {
            "target": target,
            "bounty_goal": bounty_goal[:500],
            "operator_prompt": operator_prompt[:500],
            "stats": {
                "total_tries": len(tries),
                "keep_tries": keep_count,
                "discard_tries": discard_count,
                "findings_count": len(findings),
                "authenticated_sessions": len(sessions),
                "api_graph_endpoints": len(api_eps),
            },
            "active_constraints": [
                {"type": c.get("constraint_type"), "pattern": c.get("pattern")}
                for c in constraints[:15]
            ],
            "active_hypotheses": active_hyps,
            "recent_tries": recent_rows,
        }

    def _deterministic_audit(self, digest: dict[str, Any]) -> dict[str, Any]:
        """Offline fallback audit that catches obvious loops, WAF blocks, and auth deadlocks."""
        recent = digest.get("recent_tries") or []
        stats = digest.get("stats") or {}
        issues: list[str] = []
        tools_to_avoid: list[dict[str, str]] = []
        new_hyps: list[dict[str, Any]] = []
        lessons: list[str] = []
        operator_question = ""

        auth_reqs = [r for r in recent if r.get("outcome") == "AUTH_REQUIRED" or "no_identity" in str(r.get("log_excerpt") or "").lower()]
        waf_hits = [
            r
            for r in recent
            if r.get("outcome") == "WAF_OR_RATE_LIMITED"
            or any(
                m in str(r.get("log_excerpt") or "").lower()
                for m in (
                    "security checkpoint",
                    "request-challenge",
                    "datadome",
                    "wdctx=",
                    "captcha-delivery.com",
                    "http/2 429",
                    "http/1.1 429",
                )
            )
        ]
        syntax_crashes = [r for r in recent if int(r.get("rc") or 0) == 2]

        if len(auth_reqs) >= 2 and int(stats.get("authenticated_sessions") or 0) == 0:
            issues.append(
                f"{len(auth_reqs)} recent tries skipped due to missing authentication (0 sessions in vault)."
            )
            lessons.append(
                "Do not repeat authenticated logic-abuse/BOLA probes until a valid session exists in the Session Vault."
            )
            operator_question = (
                "Authenticated testing is blocked because no session is stored in the Session Vault. "
                "Please log in via the Sessions UI (Account A) or provide a valid session cookie/token."
            )

        if len(waf_hits) >= 2:
            issues.append(
                f"{len(waf_hits)} recent tries hit a WAF / anti-bot security checkpoint."
            )
            lessons.append(
                "Target is behind an anti-bot WAF checkpoint; avoid blind headless retries or noisy path fuzzing and prefer static JS bundle analysis (js_reverse) or an operator-imported browser session."
            )
            new_hyps.append(
                {
                    "title": "Static JS bundle & sourcemap reverse-engineering to bypass WAF and map real backend APIs",
                    "layer": "web_spa",
                    "component": "reflector-js-reverse",
                    "priority": 110.0,
                    "rationale": "WAF/anti-bot checkpoint blocks direct probes; static JS chunk analysis reveals real API routes, Firebase/BaaS config, and client tier checks.",
                }
            )
            if not operator_question:
                operator_question = (
                    "The target's WAF/anti-bot checkpoint is blocking automated headless browser logins. "
                    "Please complete login in your browser and import the session via the Sessions UI."
                )

        if len(syntax_crashes) >= 2:
            bad_tools = sorted({str(r.get("tool") or "") for r in syntax_crashes if r.get("tool")})
            for bt in bad_tools:
                issues.append(f"Tool '{bt}' repeatedly exited with rc=2 (invalid CLI flags).")
                tools_to_avoid.append({"tool": bt, "reason": "Repeated rc=2 CLI syntax failure"})

        is_productive = not issues and int(stats.get("keep_tries") or 0) > 0
        assessment = (
            "Progress looks healthy."
            if is_productive
            else "Detected unproductive loop or blocker in recent logs; applying course corrections."
        )
        return {
            "is_productive": is_productive,
            "assessment": assessment,
            "issues_detected": issues,
            "tools_to_avoid": tools_to_avoid,
            "hypotheses_to_drop": [],
            "new_hypotheses": new_hyps,
            "strategic_lessons": lessons,
            "operator_question": operator_question,
        }

    async def reflect(
        self,
        *,
        mission_id: str,
        step_num: int,
        target: str,
        bounty_goal: str,
        operator_prompt: str,
        trigger_reason: str,
    ) -> ReflectionReport:
        """Run an LLM-powered (with deterministic fallback) audit of recent logs and apply fixes."""
        self._last_reflection_step = step_num
        digest = self._build_audit_digest(
            mission_id=mission_id,
            target=target,
            bounty_goal=bounty_goal,
            operator_prompt=operator_prompt,
        )

        raw_plan: dict[str, Any] | None = None
        used_llm = False
        if self.router is not None:
            try:
                resp = await self.router.chat(
                    role="orchestrator",
                    messages=[
                        {
                            "role": "system",
                            "content": (
                                "You are the lead offensive security researcher auditing your own live RedLoom mission logs. "
                                "Inspect the recent tries, actual stdout/stderr log excerpts, exit codes, session vault state, "
                                "and active hypotheses. Be brutally honest and pragmatic:\n"
                                "1. Are we actually making progress toward the bounty goal, or spinning our wheels?\n"
                                "2. Spot concrete blockers in the logs: WAF/anti-bot checkpoints (e.g. Vercel Security Checkpoint, "
                                "Cloudflare Turnstile), missing auth sessions (`no_identity`), tools crashing with bad flags (`rc=2`), "
                                "irrelevant scans (e.g. router/IoT/PHP checks on a Next.js app), or fake third-party SDK URLs.\n"
                                "3. Recommend concrete course corrections: tools to pause, unproductive hypothesis IDs to drop, "
                                "up to 3 smarter new hypotheses (e.g. `web_spa` for `js_reverse`, `auth_fuzz`, `web_api`) that can be executed "
                                "by automated tools (NEVER queue manual-operator-only tasks like 'Manual Session Import' as hypotheses), "
                                "and concise strategic lessons.\n"
                                "4. Set `operator_question` ONLY if human intervention is genuinely needed right now "
                                "(e.g. anti-bot challenge blocking headless login so the operator should import a session via Sessions UI). "
                                "Never echo plaintext passwords or secrets in `operator_question`.\n"
                                "Output ONLY valid JSON matching the schema."
                            ),
                        },
                        {
                            "role": "user",
                            "content": f"TRIGGER: {trigger_reason}\n\nMISSION AUDIT DIGEST:\n{json.dumps(digest, indent=2)[:12000]}",
                        },
                    ],
                    json_schema=REFLECTION_SCHEMA,
                    temperature=0.2,
                    max_tokens=900,
                )
                if isinstance(resp.parsed_json, dict) and resp.parsed_json.get("assessment"):
                    raw_plan = resp.parsed_json
                    used_llm = True
            except Exception:
                raw_plan = None

        if raw_plan is None:
            raw_plan = self._deterministic_audit(digest)

        return self._apply_reflection(
            mission_id=mission_id,
            step_num=step_num,
            trigger_reason=trigger_reason,
            plan=raw_plan,
            used_llm=used_llm,
        )

    def _apply_reflection(
        self,
        *,
        mission_id: str,
        step_num: int,
        trigger_reason: str,
        plan: dict[str, Any],
        used_llm: bool,
    ) -> ReflectionReport:
        report = ReflectionReport(
            step_num=step_num,
            trigger_reason=trigger_reason,
            is_productive=bool(plan.get("is_productive", True)),
            assessment=redact_secrets_in_text(str(plan.get("assessment") or "").strip())[:800],
            issues_detected=[redact_secrets_in_text(str(x).strip())[:240] for x in (plan.get("issues_detected") or []) if str(x).strip()][:8],
            used_llm=used_llm,
        )

        # 1. Apply TOOL_AVOID constraints for tools that are wasting budget or crashing
        for entry in (plan.get("tools_to_avoid") or [])[:4]:
            if isinstance(entry, dict):
                tname = str(entry.get("tool") or "").strip().lower()
                reason = str(entry.get("reason") or "paused by self-reflection audit").strip()[:200]
            else:
                tname = str(entry).strip().lower()
                reason = "paused by self-reflection audit"
            if tname and re.match(r"^[a-z0-9_-]{2,40}$", tname):
                self.store.add_constraint(
                    mission_id,
                    scope_key="*",
                    constraint_type="TOOL_AVOID",
                    pattern=tname,
                    remediation=f"Self-reflection audit: {reason}",
                )
                report.tools_blocked.append(tname)

        # 2. Drop unproductive pending hypotheses
        valid_ids = {int(h["id"]) for h in self.store.list_hypotheses(mission_id) if h.get("status") == "PENDING"}
        for raw_hid in (plan.get("hypotheses_to_drop") or [])[:5]:
            try:
                hid = int(raw_hid)
            except (TypeError, ValueError):
                continue
            if hid in valid_ids:
                self.store.update_hypothesis(hid, status="DISCARDED")
                report.hypotheses_dropped.append(hid)

        # 3. Queue smarter new hypotheses (bounded to 3; skip dead layers, near-duplicates, and manual-only actions)
        existing_titles = {str(h.get("title") or "").strip().lower() for h in self.store.list_hypotheses(mission_id)}
        dead_layers = {
            str(c.get("pattern") or "").strip().lower()
            for c in self.store.list_constraints(mission_id)
            if str(c.get("constraint_type") or "") == "DEAD_VECTOR"
        }
        for nh in (plan.get("new_hypotheses") or [])[:3]:
            if not isinstance(nh, dict):
                continue
            title = redact_secrets_in_text(str(nh.get("title") or "").strip())[:160]
            layer = str(nh.get("layer") or "web_recon").strip()
            component = str(nh.get("component") or f"reflector-{layer}").strip()[:64]
            rationale = redact_secrets_in_text(str(nh.get("rationale") or "Queued by self-reflection log audit.").strip())[:400]
            try:
                priority = min(120.0, max(50.0, float(nh.get("priority") or 105.0)))
            except (TypeError, ValueError):
                priority = 105.0
            if (
                not title
                or layer.lower() in dead_layers
                or _MANUAL_ONLY_HYP_RE.search(title)
                or _is_near_duplicate_title(title, existing_titles)
            ):
                continue
            existing_titles.add(title.lower())
            new_id = self.store.add_hypothesis(
                mission_id,
                title=title,
                component=component,
                layer=layer,
                priority=priority,
                rationale=rationale,
                max_attempts=3,
            )
            report.hypotheses_added.append(new_id)

        # 4. Record strategic lessons
        for lesson in (plan.get("strategic_lessons") or [])[:5]:
            txt = redact_secrets_in_text(str(lesson).strip())[:300]
            if txt:
                self.store.add_lesson(mission_id, scope_key="*", lesson_text=f"[Reflection] {txt}")
                report.lessons_added.append(txt)

        # 5. Deduplicated operator question when human action is genuinely required
        op_q = redact_secrets_in_text(str(plan.get("operator_question") or "").strip())[:500]
        if op_q:
            key = re.sub(r"\W+", "", op_q.lower())[:60]
            if key not in self._asked_operator_keys:
                self._asked_operator_keys.add(key)
                report.operator_question = op_q

        if report.is_productive:
            self._consecutive_unproductive = 0
        else:
            self._consecutive_unproductive += 1

        return report
