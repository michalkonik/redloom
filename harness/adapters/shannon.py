"""Shannon orchestration adapter: white-box source-to-live-verification behind the 120 s contract.

Drives `python -m harness.tools.shannonctl` (fast one-shot control calls). The actual Shannon
scan (github.com/KeygraphHQ/shannon — white-box source-code analysis + live Docker/Temporal
exploitation, "No exploit, no report") runs detached; the orchestrator polls `status` and
ingests verified exploits (`shannon_exploit_verified`) alongside rich analysis leads
(`signals.shannon_analysis_leads`) so it can interpret partial/blocked sinks and chain follow-ups.

Architectural notes:
- Uses `role_key = "shannon"` so Runner resolves `config.yaml`'s `llm.roles.shannon`
  (`qwen3.8-flash-next-uncensored-2` on local `llama-swap`) and routes Shannon strictly locally.
- Overrides `build_command()` cleanly instead of inheriting `BuiltinProbeAdapter._sanitize_builtin_args()`
  so subcommands (`start` / `status` / `collect` / `stop`) and Shannon control flags are preserved.
- Uses active executable verification via `HostDoctor.probe_executable()` so an unbuilt clone
  (`apps/cli/dist/index.mjs` missing) is never reported as runnable.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from harness.adapters.surface import BuiltinProbeAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel
from harness.tools.shannonctl import (
    DEFAULT_LLM_API_BASE,
    DEFAULT_LLM_API_KEY,
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_SHANNON_MODEL,
    DEFAULT_SHANNON_PROVIDER,
    _normalize_model_spec,
)

_SHANNON_SUBCOMMANDS = ("start", "status", "collect", "stop")
_SHANNON_VALUE_FLAGS = frozenset(
    {
        "--target-url",
        "--repo-path",
        "--auth-config",
        "--mission-dir",
        "--state-dir",
        "--shannon-bin",
        "--workspace",
        "--description",
        "--scope-in",
        "--scope-out",
        "--rules-of-engagement",
        "--agentic-sast",
        "--exploit",
        "--max-concurrency",
        "--wall-clock",
        "--model",
        "--api-base",
        "--api-key",
    }
)
_SHANNON_BOOL_FLAGS = frozenset({"--pipeline-testing", "--validate-model"})


class ShannonAdapter(BuiltinProbeAdapter):
    """White-box source-to-live-verification lane powered by KeygraphHQ Shannon.

    Tiers: start (INTRUSIVE — analyzes mounted source code and runs live browser/HTTP exploits)
    -> status/stop (LOW, file/Temporal reads & cleanup) -> collect (LOW).
    """

    module = "harness.tools.shannonctl"
    name = "shannon"
    aliases = ("shannonctl", "whitebox_verify", "shannon_orchestration")
    layer = "deep_exploit"
    default_risk = RiskLevel.INTRUSIVE
    is_heavy = True
    role_key = "shannon"

    def _resolve_shannon_binary(self, tools_root: Path | None = None) -> Path | None:
        candidates: list[Path] = []
        env_bin = os.environ.get("BH_SHANNON_BIN", "").strip()
        if env_bin:
            candidates.append(Path(env_bin).expanduser())
        root = Path(tools_root).expanduser() if tools_root else Path("~/.tools").expanduser()
        candidates.append(root / "src" / "shannon" / "shannon")
        for cand in candidates:
            if cand.exists():
                return cand
        found = shutil.which("shannon")
        return Path(found) if found else None

    def binary_available(self, tools_root: Path | None = None) -> bool:
        binary = self._resolve_shannon_binary(tools_root=tools_root)
        if binary is None:
            return False
        ok, _cmd, _out, _err = probe_executable([str(binary)], probe_flags=("--help", "--version"))
        return ok

    def _sanitize_shannon_args(self, target: str, args: list[str]) -> tuple[str, list[str]]:
        """Extract valid shannonctl subcommand and curated flags, dropping unknown LLM inventions."""
        subcommand = "start"
        clean_flags: list[str] = []
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue
            low = tok.lower()
            if low in _SHANNON_SUBCOMMANDS:
                subcommand = low
                i += 1
                continue
            if low in ("--url", "--target", "-u", "-t"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            if low.startswith(("--url=", "--target=")):
                i += 1
                continue
            if low in _SHANNON_BOOL_FLAGS:
                clean_flags.append(low)
                i += 1
                continue
            if low in _SHANNON_VALUE_FLAGS and i + 1 < len(args):
                clean_flags.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in _SHANNON_VALUE_FLAGS):
                clean_flags.append(tok)
                i += 1
                continue
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-") and not str(args[i + 1]).startswith("http")) else 1
                continue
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
        subcommand, clean_flags = self._sanitize_shannon_args(target, args)
        cmd = [sys.executable, "-m", self.module, subcommand, target, *clean_flags]

        env = dict(os.environ)
        overrides = dict(env_overrides or {})
        env.update(overrides)

        # Bridge harness LLM router config to Shannon's local llama-swap contract.
        api_base = overrides.get("OPENAI_API_BASE") or env.get("SHANNON_AI_BASE_URL") or DEFAULT_LLM_API_BASE
        api_key = overrides.get("OPENAI_API_KEY") or env.get("SHANNON_AI_API_KEY") or DEFAULT_LLM_API_KEY
        harness_model = overrides.get("HARNESS_LLM_MODEL") or ""
        if harness_model:
            prov, mid = _normalize_model_spec(harness_model)
            shannon_model = f"{prov}:{mid}"
        else:
            raw_existing = env.get("SHANNON_AI_MODEL") or f"{DEFAULT_SHANNON_PROVIDER}:{DEFAULT_SHANNON_MODEL}"
            prov, mid = _normalize_model_spec(raw_existing)
            shannon_model = f"{prov}:{mid}"

        env["SHANNON_AI_BASE_URL"] = api_base
        env["SHANNON_AI_API_KEY"] = api_key
        env["SHANNON_AI_MODEL"] = shannon_model
        env.setdefault("SHANNON_MAX_CONCURRENCY", DEFAULT_MAX_CONCURRENCY)

        if not env.get("BH_SHANNON_BIN"):
            resolved = self._resolve_shannon_binary(tools_root=tools_root)
            if resolved is not None:
                env["BH_SHANNON_BIN"] = str(resolved)

        return cmd, env
