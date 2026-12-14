"""Strix orchestration adapter: long-running external agentic scans behind the 120 s tool contract.

Drives `python -m harness.tools.strixctl` (fast one-shot control calls). The actual Strix scan
(github.com/usestrix/strix — open-source multi-agent pentester in a Docker sandbox) runs detached;
the planner polls it with status/collect hypotheses on later iterations and ingests PoC-backed
findings as TIER_A `strix_poc_validated` candidates.

Architectural notes:
- Uses `role_key = "strix"` so Runner resolves `config.yaml`'s `llm.roles.strix`
  (`qwen3.8-flash-next-uncensored-2` on local `llama-swap`) and routes Strix strictly locally.
- Overrides `build_command()` cleanly instead of inheriting `BuiltinProbeAdapter._sanitize_builtin_args()`
  so subcommands (`start` / `status` / `collect` / `stop`) and Strix control flags are preserved.
- Uses active executable verification via `HostDoctor.probe_executable()` so empty virtualenvs
  are never treated as runnable.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from harness.adapters.surface import BuiltinProbeAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel, StructuredToolResult
from harness.tools.strixctl import (
    DEFAULT_LLM_API_BASE,
    DEFAULT_LLM_API_KEY,
    DEFAULT_LLM_PREFLIGHT_TIMEOUT,
    DEFAULT_SANDBOX_MEM_LIMIT,
    DEFAULT_STRIX_API_TYPE,
    DEFAULT_STRIX_LLM,
)

_STRIX_SUBCOMMANDS = ("start", "status", "collect", "stop")
_STRIX_VALUE_FLAGS = frozenset(
    {
        "--state-dir",
        "--strix-bin",
        "--scan-mode",
        "--max-turns",
        "--max-budget",
        "--skills",
        "--instruction",
        "--instruction-file",
        "--brief-summary",
        "--scope-in",
        "--scope-out",
        "--session-header",
        "--session-file",
        "--workspace-file",
        "--sandbox-network",
        "--mem-limit",
        "--wall-clock",
    }
)


def _format_strix_llm(model_name: str) -> str:
    """Format a harness model ID for Strix's LiteLLM `STRIX_LLM` env var."""
    cleaned = (model_name or "").strip()
    if not cleaned:
        return DEFAULT_STRIX_LLM
    if "/" in cleaned:
        return cleaned
    return f"openai/{cleaned}"


class StrixCtlAdapter(BuiltinProbeAdapter):
    """Deep-exploitation lane: hand a lead (or a stalled area) to a detached Strix agent team.

    Tiers: start (INTRUSIVE — the scan actively attacks the target with its own browser/proxy)
    -> status/stop (LOW, file reads / cleanup) -> collect (LOW). One concurrent run per origin.
    """

    module = "harness.tools.strixctl"
    name = "strixctl"
    aliases = ("strix", "deep_exploit", "strix_orchestration")
    layer = "deep_exploit"
    default_risk = RiskLevel.INTRUSIVE
    is_heavy = True
    role_key = "strix"

    def _resolve_strix_binary(self, tools_root: Path | None = None) -> Path | None:
        candidates: list[Path] = []
        env_bin = os.environ.get("BH_STRIX_BIN", "").strip()
        if env_bin:
            candidates.append(Path(env_bin).expanduser())
        root = Path(tools_root).expanduser() if tools_root else Path("~/.tools").expanduser()
        candidates.extend(
            [
                root / "venvs" / "strix" / "bin" / "strix",
                Path("~/.venvs/strix/bin/strix").expanduser(),
            ]
        )
        for cand in candidates:
            if cand.exists():
                return cand
        found = shutil.which("strix")
        return Path(found) if found else None

    def binary_available(self, tools_root: Path | None = None) -> bool:
        binary = self._resolve_strix_binary(tools_root=tools_root)
        if binary is None:
            return False
        ok, _cmd, _out, _err = probe_executable([str(binary)], probe_flags=("--help", "--version"))
        return ok

    def _sanitize_strix_args(self, target: str, args: list[str]) -> tuple[str, list[str]]:
        """Extract valid strixctl subcommand and curated flags, dropping unknown LLM inventions."""
        subcommand = "start"
        clean_flags: list[str] = []
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue
            low = tok.lower()
            if low in _STRIX_SUBCOMMANDS:
                subcommand = low
                i += 1
                continue
            # Strip redundant target flags (positional target is appended cleanly)
            if low in ("--url", "--target", "-u", "-t"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            if low.startswith(("--url=", "--target=")):
                i += 1
                continue
            if low in _STRIX_VALUE_FLAGS and i + 1 < len(args):
                clean_flags.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in _STRIX_VALUE_FLAGS):
                clean_flags.append(tok)
                i += 1
                continue
            # Drop unknown --flags (and their non-flag values) so argparse never exits 2
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-") and not str(args[i + 1]).startswith("http")) else 1
                continue
            # Skip duplicate positional target tokens
            if target and tok.rstrip("/") == target.rstrip("/"):
                i += 1
                continue
            i += 1
        return subcommand, clean_flags

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        subcommand, clean_flags = self._sanitize_strix_args(target, args)
        cmd = [sys.executable, "-m", self.module, subcommand, target, *clean_flags]

        env = dict(os.environ)
        overrides = dict(env_overrides or {})
        env.update(overrides)

        # Bridge harness LLM router config to Strix's LiteLLM env contract (strictly local).
        api_base = overrides.get("OPENAI_API_BASE") or env.get("LLM_API_BASE") or DEFAULT_LLM_API_BASE
        api_key = overrides.get("OPENAI_API_KEY") or env.get("LLM_API_KEY") or DEFAULT_LLM_API_KEY
        harness_model = overrides.get("HARNESS_LLM_MODEL") or ""
        strix_llm = (
            _format_strix_llm(harness_model)
            if harness_model
            else (env.get("STRIX_LLM") or DEFAULT_STRIX_LLM)
        )

        env["LLM_API_BASE"] = api_base
        env["LLM_API_KEY"] = api_key
        env["STRIX_LLM"] = strix_llm
        env.setdefault("STRIX_API_TYPE", DEFAULT_STRIX_API_TYPE)
        env.setdefault("LLM_PREFLIGHT_TIMEOUT", DEFAULT_LLM_PREFLIGHT_TIMEOUT)
        env.setdefault(
            "STRIX_SANDBOX_MEM_LIMIT",
            overrides.get("KALI_MEM_LIMIT") or DEFAULT_SANDBOX_MEM_LIMIT,
        )

        if not env.get("BH_STRIX_BIN"):
            resolved = self._resolve_strix_binary(tools_root=tools_root)
            if resolved is not None:
                env["BH_STRIX_BIN"] = str(resolved)

        return cmd, env

    def parse_output(
        self,
        *,
        target: str,
        args: list[str],
        exit_code: int,
        duration_s: float,
        stdout: str,
        stderr: str,
        timed_out: bool = False,
    ) -> StructuredToolResult:
        res = super().parse_output(
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            stdout=stdout,
            stderr=stderr,
            timed_out=timed_out,
        )
        sigs = res.signals if isinstance(res.signals, dict) else {}
        if sigs.get("strix_status") == "failed" and not res.candidate_findings:
            res.error_kind = "TOOL_CRASH"
            err_msg = str(sigs.get("strix_error") or sigs.get("failure_note") or "").strip().replace("\n", " ")[:240]
            if err_msg:
                res.summary_text = f"strixctl run {sigs.get('run_id', '')} failed (exit={sigs.get('exit_code')}): {err_msg}"
        return res
