"""Startup health diagnostics and automatic configuration tuning proposals.

On every new start of the harness, inspects the previous run's event log for
critical failures, unclean shutdowns, local LLM timeouts/OOM/context overflows/refusals,
host RAM pressure, and recurring tool faults — then proposes concrete, safe
configuration changes (and can apply operator-approved patches with backup).
"""

from __future__ import annotations

import shutil
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from harness.config import HarnessConfig
from harness.core.event_log import EventCategory, EventLogger, EventSeverity
from harness.models import utc_now_iso


@dataclass
class ConfigChangeProposal:
    proposal_id: str
    config_path: str
    current_value: Any
    proposed_value: Any
    severity: str  # CRITICAL | HIGH | MEDIUM
    category: str  # RAM | LLM | TOOL | GENERAL
    reason: str
    evidence_codes: list[str] = field(default_factory=list)
    applied: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "config_path": self.config_path,
            "current_value": self.current_value,
            "proposed_value": self.proposed_value,
            "severity": self.severity,
            "category": self.category,
            "reason": self.reason,
            "evidence_codes": self.evidence_codes,
            "applied": self.applied,
        }


@dataclass
class StartupDiagnosticReport:
    current_run_id: str
    previous_run_id: str | None
    previous_run_clean_shutdown: bool
    critical_count: int
    error_count: int
    warning_count: int
    summary: str
    issues_detected: list[dict[str, Any]] = field(default_factory=list)
    proposals: list[ConfigChangeProposal] = field(default_factory=list)
    analyzed_at: str = field(default_factory=utc_now_iso)

    @property
    def needs_attention(self) -> bool:
        return bool(self.proposals) or self.critical_count > 0 or not self.previous_run_clean_shutdown

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_run_id": self.current_run_id,
            "previous_run_id": self.previous_run_id,
            "previous_run_clean_shutdown": self.previous_run_clean_shutdown,
            "critical_count": self.critical_count,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "needs_attention": self.needs_attention,
            "summary": self.summary,
            "issues_detected": self.issues_detected,
            "proposals": [p.to_dict() for p in self.proposals],
            "analyzed_at": self.analyzed_at,
        }

    def format_cli_banner(self) -> str:
        if not self.previous_run_id:
            return "[STARTUP DIAGNOSTICS] No previous run recorded. Event log initialized cleanly."
        lines = [
            f"[STARTUP DIAGNOSTICS] Previous run: {self.previous_run_id} | "
            f"clean_shutdown={self.previous_run_clean_shutdown} | "
            f"CRITICAL={self.critical_count} ERROR={self.error_count} WARNING={self.warning_count}",
            f"  Summary: {self.summary}",
        ]
        for prop in self.proposals:
            lines.append(
                f"  - [{prop.severity}] {prop.config_path}: {prop.current_value!r} -> {prop.proposed_value!r} "
                f"({prop.reason})"
            )
        return "\n".join(lines)


class StartupDiagnosticsAnalyzer:
    """Inspects previous run events and generates actionable config proposals."""

    def __init__(self, event_logger: EventLogger, config: HarnessConfig) -> None:
        self.event_logger = event_logger
        self.config = config

    def _find_previous_run_id(self) -> str | None:
        runs = [r for r in self.event_logger.list_runs() if r != self.event_logger.run_id]
        return runs[-1] if runs else None

    def analyze_previous_run(self, *, emit_event: bool = True) -> StartupDiagnosticReport:
        prev_run_id = self._find_previous_run_id()
        if not prev_run_id:
            return StartupDiagnosticReport(
                current_run_id=self.event_logger.run_id,
                previous_run_id=None,
                previous_run_clean_shutdown=True,
                critical_count=0,
                error_count=0,
                warning_count=0,
                summary="First recorded run; no prior errors detected.",
            )

        events = self.event_logger.read_events(run_id=prev_run_id)
        sev_counts = Counter(str(e.get("severity", "INFO")).upper() for e in events)
        code_counts = Counter(str(e.get("event_code", "")) for e in events)
        # Only server/daemon runs that emitted RUN_STARTED can have an unclean shutdown.
        had_run_started = code_counts["RUN_STARTED"] > 0
        clean_shutdown = (not had_run_started) or (code_counts["RUN_STOPPED"] > 0)

        issues: list[dict[str, Any]] = []
        proposals: list[ConfigChangeProposal] = []
        seen_paths: set[str] = set()

        def add_proposal(
            pid: str,
            cfg_path: str,
            current: Any,
            proposed: Any,
            severity: str,
            category: str,
            reason: str,
            evidence_codes: list[str],
        ) -> None:
            if cfg_path in seen_paths or current == proposed:
                return
            seen_paths.add(cfg_path)
            proposals.append(
                ConfigChangeProposal(
                    proposal_id=pid,
                    config_path=cfg_path,
                    current_value=current,
                    proposed_value=proposed,
                    severity=severity,
                    category=category,
                    reason=reason,
                    evidence_codes=evidence_codes,
                )
            )

        # 1. Unclean shutdown (possible host/OOM kill or unhandled crash)
        if not clean_shutdown and code_counts["RUN_STARTED"] > 0:
            issues.append(
                {
                    "code": "UNEXPECTED_SHUTDOWN",
                    "severity": "CRITICAL",
                    "count": 1,
                    "message": f"Previous run '{prev_run_id}' did not record RUN_STOPPED (possible crash or OOM killer).",
                }
            )

        # 2. RAM / OOM pressure analysis
        ram_red = code_counts["RAM_RED_OOM_PAUSE"] + code_counts["RAM_CHILD_TERMINATED"] + code_counts["MISSION_PAUSED_LOW_RAM"]
        ram_orange = code_counts["RAM_ORANGE_PRESSURE"]
        ram_yellow = code_counts["RAM_YELLOW_PRESSURE"]

        if ram_red > 0 or (not clean_shutdown and (ram_orange > 0 or ram_yellow >= 2)):
            issues.append(
                {
                    "code": "RAM_OOM_PRESSURE",
                    "severity": "CRITICAL",
                    "count": max(1, ram_red + ram_orange),
                    "message": f"Severe host RAM pressure in previous run (RED={ram_red}, ORANGE={ram_orange}, YELLOW={ram_yellow}).",
                }
            )
            cfg_rg = self.config.resource_guard
            cfg_llm = self.config.llm
            cfg_run = self.config.runner

            # Raise green/yellow thresholds to compact earlier before OOM
            if cfg_rg.green_min_available_gb < 16.0:
                add_proposal(
                    "ram-raise-green-watermark",
                    "resource_guard.green_min_available_gb",
                    cfg_rg.green_min_available_gb,
                    round(min(20.0, cfg_rg.green_min_available_gb + 4.0), 1),
                    "CRITICAL",
                    "RAM",
                    "Previous run hit RED/OOM pressure; trigger proactive session compression earlier.",
                    ["RAM_RED_OOM_PAUSE", "RAM_ORANGE_PRESSURE"],
                )
            if cfg_rg.green_max_concurrency > 1:
                add_proposal(
                    "ram-limit-concurrency",
                    "resource_guard.green_max_concurrency",
                    cfg_rg.green_max_concurrency,
                    1,
                    "CRITICAL",
                    "RAM",
                    "Limit concurrent tool containers to 1 to reduce peak RAM alongside llama-swap.",
                    ["RAM_RED_OOM_PAUSE", "RAM_CHILD_TERMINATED"],
                )
            if cfg_llm.roles.utility_compactor != cfg_llm.fallback_uncensored_model:
                add_proposal(
                    "ram-disable-parallel-gemma",
                    "llm.roles.utility_compactor",
                    cfg_llm.roles.utility_compactor,
                    cfg_llm.fallback_uncensored_model,
                    "HIGH",
                    "RAM",
                    "Disable parallel second model loading (run single-model mode on primary uncensored model) to save host RAM.",
                    ["RAM_RED_OOM_PAUSE", "RAM_ORANGE_PRESSURE"],
                )
            if cfg_run.docker_mem_limit == "4g":
                add_proposal(
                    "ram-tighten-docker-mem",
                    "runner.docker_mem_limit",
                    cfg_run.docker_mem_limit,
                    "2g",
                    "HIGH",
                    "RAM",
                    "Reduce per-container Docker memory cap from 4g to 2g to protect llama-swap from host OOM.",
                    ["RAM_RED_OOM_PAUSE", "RAM_CHILD_TERMINATED"],
                )
            if cfg_llm.max_context_ratio > 0.45:
                add_proposal(
                    "ram-tighten-context-ratio",
                    "llm.max_context_ratio",
                    cfg_llm.max_context_ratio,
                    0.45,
                    "MEDIUM",
                    "RAM",
                    "Lower context window budget ratio to shrink KV cache pressure and compact sooner.",
                    ["RAM_RED_OOM_PAUSE", "RAM_ORANGE_PRESSURE"],
                )
        elif ram_orange >= 2 or ram_yellow >= 4:
            issues.append(
                {
                    "code": "RAM_FREQUENT_PRESSURE",
                    "severity": "ERROR",
                    "count": ram_orange + ram_yellow,
                    "message": f"Frequent RAM pressure warnings in previous run (ORANGE={ram_orange}, YELLOW={ram_yellow}).",
                }
            )
            if self.config.mission.compaction_interval_tries > 5:
                add_proposal(
                    "ram-faster-compaction",
                    "mission.compaction_interval_tries",
                    self.config.mission.compaction_interval_tries,
                    5,
                    "MEDIUM",
                    "RAM",
                    "Compact session state every 5 tries instead of 8 to keep RAM usage steady.",
                    ["RAM_ORANGE_PRESSURE", "RAM_YELLOW_PRESSURE"],
                )

        # 3. Local LLM timeouts / connection / HTTP 5xx / context overflow / refusals
        llm_timeouts = code_counts["LLM_TIMEOUT"]
        llm_conn = code_counts["LLM_CONNECTION_ERROR"] + code_counts["LLM_HTTP_ERROR"]
        llm_ctx = code_counts["LLM_CONTEXT_OVERFLOW"]
        llm_refusals = code_counts["LLM_REFUSAL_FALLBACK"]
        llm_json_err = code_counts["LLM_MALFORMED_JSON"]

        if llm_timeouts > 0:
            issues.append(
                {
                    "code": "LLM_TIMEOUT",
                    "severity": "ERROR" if llm_timeouts == 1 else "CRITICAL",
                    "count": llm_timeouts,
                    "message": f"Local LLM timed out {llm_timeouts} time(s) during previous run (model cold-load or long prompt).",
                }
            )
            if self.config.llm.timeout_s < 240.0:
                add_proposal(
                    "llm-increase-timeout",
                    "llm.timeout_s",
                    self.config.llm.timeout_s,
                    min(300.0, round(self.config.llm.timeout_s * 2.0, 1)),
                    "HIGH",
                    "LLM",
                    "Increase local llama-swap HTTP timeout to accommodate model cold-load and long reasoning turns.",
                    ["LLM_TIMEOUT"],
                )

        if llm_conn > 0:
            issues.append(
                {
                    "code": "LLM_CONNECTION_ERROR",
                    "severity": "CRITICAL",
                    "count": llm_conn,
                    "message": f"Failed to reach local llama-swap endpoint {llm_conn} time(s). Verify systemd llama-swap service and RAM headroom.",
                }
            )
            if self.config.llm.roles.utility_compactor != self.config.llm.fallback_uncensored_model:
                add_proposal(
                    "llm-avoid-model-swap-thrashing",
                    "llm.roles.utility_compactor",
                    self.config.llm.roles.utility_compactor,
                    self.config.llm.fallback_uncensored_model,
                    "HIGH",
                    "LLM",
                    "Consolidate onto a single loaded llama-swap model to prevent swap/eviction errors.",
                    ["LLM_CONNECTION_ERROR", "LLM_HTTP_ERROR"],
                )

        if llm_ctx > 0:
            issues.append(
                {
                    "code": "LLM_CONTEXT_OVERFLOW",
                    "severity": "ERROR",
                    "count": llm_ctx,
                    "message": f"Local LLM context window exceeded {llm_ctx} time(s).",
                }
            )
            if self.config.llm.max_context_ratio > 0.40:
                add_proposal(
                    "llm-reduce-context-ratio",
                    "llm.max_context_ratio",
                    self.config.llm.max_context_ratio,
                    0.40,
                    "HIGH",
                    "LLM",
                    "Lower max_context_ratio from current value to 0.40 to prevent context-length overflows.",
                    ["LLM_CONTEXT_OVERFLOW"],
                )
            if self.config.mission.compaction_interval_tries > 4:
                add_proposal(
                    "llm-compact-more-often",
                    "mission.compaction_interval_tries",
                    self.config.mission.compaction_interval_tries,
                    4,
                    "MEDIUM",
                    "LLM",
                    "Compact rolling mission brief every 4 tries to avoid context overflow.",
                    ["LLM_CONTEXT_OVERFLOW"],
                )

        if llm_refusals >= 2:
            # Inspect which role triggered refusals
            refusal_roles = Counter(
                str((e.get("details") or {}).get("role", ""))
                for e in events
                if e.get("event_code") == "LLM_REFUSAL_FALLBACK"
            )
            issues.append(
                {
                    "code": "LLM_REFUSAL_FALLBACK",
                    "severity": "WARNING",
                    "count": llm_refusals,
                    "message": f"Censored model refused {llm_refusals} authorized assessment turn(s) and had to fall back.",
                }
            )
            for role, cnt in refusal_roles.items():
                if role and cnt >= 2 and hasattr(self.config.llm.roles, role):
                    cur_model = getattr(self.config.llm.roles, role)
                    add_proposal(
                        f"llm-reassign-{role}-uncensored",
                        f"llm.roles.{role}",
                        cur_model,
                        self.config.llm.fallback_uncensored_model,
                        "MEDIUM",
                        "LLM",
                        f"Role '{role}' hit {cnt} safety refusals on '{cur_model}'; route directly to uncensored model.",
                        ["LLM_REFUSAL_FALLBACK"],
                    )

        if llm_json_err >= 3:
            issues.append(
                {
                    "code": "LLM_MALFORMED_JSON",
                    "severity": "ERROR",
                    "count": llm_json_err,
                    "message": f"Local LLM returned malformed JSON {llm_json_err} times.",
                }
            )

        if code_counts["LLM_EVICTING_MODEL_AVOIDED"] > 0:
            issues.append(
                {
                    "code": "LLM_EVICTING_MODEL_AVOIDED",
                    "severity": "CRITICAL",
                    "count": code_counts["LLM_EVICTING_MODEL_AVOIDED"],
                    "message": "Configured utility_compactor model evicts primary model in llama-swap (causes 30 GB RAM thrashing).",
                }
            )
            add_proposal(
                "llm-fix-evicting-utility-model",
                "llm.roles.utility_compactor",
                self.config.llm.roles.utility_compactor,
                self.config.llm.fallback_uncensored_model,
                "CRITICAL",
                "RAM",
                "Replace exclusive/evicting utility model with primary model (or co-grouped pool model) to prevent RAM thrashing.",
                ["LLM_EVICTING_MODEL_AVOIDED"],
            )

        # 4. Recurring tool timeouts / rate-limit blocks
        tool_timeouts = code_counts["TOOL_TIMEOUT"]
        tool_waf = code_counts["TOOL_RATE_LIMITED"]
        if tool_timeouts >= 3:
            issues.append(
                {
                    "code": "TOOL_TIMEOUT",
                    "severity": "WARNING",
                    "count": tool_timeouts,
                    "message": f"Tools timed out {tool_timeouts} times during the previous run.",
                }
            )
            if self.config.runner.quick_timeout_s < 240:
                add_proposal(
                    "runner-increase-quick-timeout",
                    "runner.quick_timeout_s",
                    self.config.runner.quick_timeout_s,
                    min(300, self.config.runner.quick_timeout_s + 60),
                    "MEDIUM",
                    "TOOL",
                    "Increase quick tool timeout by 60s due to repeated timeouts in previous run.",
                    ["TOOL_TIMEOUT"],
                )
        if tool_waf >= 3:
            issues.append(
                {
                    "code": "TOOL_RATE_LIMITED",
                    "severity": "WARNING",
                    "count": tool_waf,
                    "message": f"Targets rate-limited or WAF-blocked {tool_waf} tries in previous run.",
                }
            )
            if self.config.runner.default_rate_limit_rps > 1.5:
                add_proposal(
                    "runner-lower-default-rps",
                    "runner.default_rate_limit_rps",
                    self.config.runner.default_rate_limit_rps,
                    1.0,
                    "MEDIUM",
                    "TOOL",
                    "Lower default request rate to 1.0 req/s to avoid repeated WAF/rate-limit blocks.",
                    ["TOOL_RATE_LIMITED"],
                )

        crit_n = sev_counts["CRITICAL"] + (0 if clean_shutdown else 1)
        err_n = sev_counts["ERROR"]
        warn_n = sev_counts["WARNING"]

        if proposals:
            summary = (
                f"Detected {len(issues)} issue class(es) from previous run '{prev_run_id}'. "
                f"Proposed {len(proposals)} configuration adjustment(s) to improve RAM/LLM stability."
            )
        elif crit_n > 0 or err_n > 0:
            summary = f"Previous run '{prev_run_id}' recorded {crit_n} critical and {err_n} error event(s); review event log."
        else:
            summary = f"Previous run '{prev_run_id}' completed cleanly with no critical errors."

        report = StartupDiagnosticReport(
            current_run_id=self.event_logger.run_id,
            previous_run_id=prev_run_id,
            previous_run_clean_shutdown=clean_shutdown,
            critical_count=crit_n,
            error_count=err_n,
            warning_count=warn_n,
            summary=summary,
            issues_detected=issues,
            proposals=proposals,
        )

        # Log the startup diagnostic outcome itself (unless preview-only)!
        if emit_event:
            diag_sev = (
                EventSeverity.WARNING
                if report.needs_attention
                else EventSeverity.INFO
            )
            self.event_logger.emit(
                diag_sev,
                EventCategory.STARTUP,
                "STARTUP_DIAGNOSTICS_COMPLETE",
                summary,
                component="startup_diagnostics",
                details={
                    "previous_run_id": prev_run_id,
                    "clean_shutdown": clean_shutdown,
                    "critical_count": crit_n,
                    "error_count": err_n,
                    "proposal_count": len(proposals),
                },
            )
        return report


def apply_config_proposal(
    config_file: str | Path,
    config_path: str,
    proposed_value: Any,
    event_logger: EventLogger | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Safely back up config.yaml, apply one dotted config change, validate, and log it."""
    cfg_file = Path(config_file)
    if not cfg_file.exists():
        raise FileNotFoundError(f"Config file not found: {cfg_file}")

    # Backup before editing (per house rules!)
    backup_path = cfg_file.with_suffix(cfg_file.suffix + f".bak.{utc_now_iso().replace(':', '-')}")
    shutil.copy2(cfg_file, backup_path)

    raw = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
    parts = config_path.split(".")
    cursor = raw
    for part in parts[:-1]:
        if part not in cursor or not isinstance(cursor[part], dict):
            cursor[part] = {}
        cursor = cursor[part]
    old_val = cursor.get(parts[-1])
    cursor[parts[-1]] = proposed_value

    # Validate against HarnessConfig schema BEFORE writing
    HarnessConfig.model_validate(raw)

    cfg_file.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")

    if event_logger is not None:
        event_logger.info(
            EventCategory.CONFIG,
            "CONFIG_PROPOSAL_APPLIED",
            f"Updated {config_path}: {old_val!r} -> {proposed_value!r} (backup: {backup_path.name})",
            component="startup_diagnostics",
            details={
                "config_path": config_path,
                "old_value": old_val,
                "new_value": proposed_value,
                "backup_path": str(backup_path),
            },
        )
    return backup_path, raw
