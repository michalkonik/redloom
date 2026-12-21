"""HexStrike AI managed loopback bridge adapter.

Drives ``python -m harness.tools.hexstrikectl`` to expose curated specialist
workflows from ``~/.tools/src/hexstrike-ai`` (``hexstrike_server.py``) over an
on-demand, ``127.0.0.1``-only loopback HTTP bridge with:

- Active virtualenv executable probing via ``HostDoctor.probe_executable()``
  (an unpopulated ``.venv`` is never reported as ready).
- Automatic ``--scope-target`` / ``--scope-file`` injection so ``ScopeGuard``
  validates every target parameter before forwarding to ``hexstrike_server.py``.
- ``ResourceGuard`` RAM gate and automatic idle shutdown (10 min default).
- Normalized ``StructuredToolResult`` JSON output preserving both concrete
  ``candidate_findings`` and advisory ``signals`` for orchestrator reasoning.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from harness.adapters.surface import BuiltinProbeAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel
from harness.tools.hexstrikectl import (
    CURATED_TOOLS,
    DEFAULT_IDLE_TIMEOUT_S,
    TOOL_ALIASES,
    resolve_hexstrike_paths,
    resolve_tool_spec,
)

_HEXSTRIKE_SUBCOMMANDS = frozenset({"health", "list-tools", "invoke", "stop"})
_HEXSTRIKE_VALUE_FLAGS = frozenset(
    {
        "--state-dir",
        "--mission-dir",
        "--port",
        "--idle-timeout",
        "--category",
        "--args-json",
        "--target",
        "--scope-file",
        "--scope-target",
        "--timeout",
    }
)
_HEXSTRIKE_BOOL_FLAGS = frozenset({"--start", "--no-start", "--allow-intrusive"})


class HexStrikeAdapter(BuiltinProbeAdapter):
    """Curated, scope-enforced loopback bridge to HexStrike AI specialist workflows."""

    module = "harness.tools.hexstrikectl"
    name = "hexstrike_ai"
    aliases = ("hexstrike_mcp", "hexstrike-ai", "hexstrikectl", "hexstrike")
    layer = "mcp"
    default_risk = RiskLevel.LOW
    is_heavy = False

    def binary_available(self, tools_root: Path | None = None) -> bool:
        _hdir, py_bin, server_script = resolve_hexstrike_paths(tools_root=tools_root)
        if not py_bin.exists() or not server_script.exists():
            return False
        ok, _cmd, _out, _err = probe_executable(
            [str(py_bin), str(server_script)],
            probe_flags=("--help",),
        )
        return ok

    def _sanitize_hexstrike_args(self, target: str, args: list[str]) -> list[str]:
        """Normalize orchestrator args into a clean ``hexstrikectl`` CLI invocation.

        Supports both explicit subcommands (``health``, ``list-tools``, ``invoke <tool> [json]``,
        ``stop``) and ergonomic shorthand where the orchestrator passes a curated tool name
        directly (e.g., ``["analyze_target"]`` or ``["graphql_scanner", '{"endpoint": "..."}']``).
        """
        subcommand: str | None = None
        tool_name: str | None = None
        json_arg: str | None = None
        clean_flags: list[str] = []
        has_scope_flag = False
        has_target_flag = False

        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            if not tok:
                i += 1
                continue
            low = tok.lower()

            if subcommand is None and low in _HEXSTRIKE_SUBCOMMANDS:
                subcommand = low
                i += 1
                continue

            # Shorthand: LLM passed a curated tool name directly without "invoke".
            if subcommand is None and (low in CURATED_TOOLS or low in TOOL_ALIASES):
                subcommand = "invoke"
                tool_name = resolve_tool_spec(low).name  # type: ignore[union-attr]
                i += 1
                continue

            if low in _HEXSTRIKE_BOOL_FLAGS:
                if low not in clean_flags:
                    clean_flags.append(low)
                i += 1
                continue

            if low in _HEXSTRIKE_VALUE_FLAGS and i + 1 < len(args):
                val = str(args[i + 1])
                clean_flags.extend([low, val])
                if low in ("--scope-file", "--scope-target"):
                    has_scope_flag = True
                if low == "--target":
                    has_target_flag = True
                i += 2
                continue

            if any(low.startswith(f + "=") for f in _HEXSTRIKE_VALUE_FLAGS):
                clean_flags.append(tok)
                if low.startswith(("--scope-file=", "--scope-target=")):
                    has_scope_flag = True
                if low.startswith("--target="):
                    has_target_flag = True
                i += 1
                continue

            # Ignore unknown flags cleanly so argparse never exits 2 on LLM inventions.
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-") and not str(args[i + 1]).startswith("{")) else 1
                continue

            # Positional arguments for `invoke <tool> [json_args]`
            if subcommand == "invoke":
                if tool_name is None:
                    spec = resolve_tool_spec(tok)
                    tool_name = spec.name if spec else tok
                    i += 1
                    continue
                if json_arg is None and tok.startswith("{"):
                    json_arg = tok
                    i += 1
                    continue

            i += 1

        if subcommand is None:
            # Default safe behavior when invoked with only a target: run passive target profiling.
            subcommand = "invoke"
            tool_name = "analyze_target"

        if subcommand == "invoke":
            chosen_tool = tool_name or "analyze_target"
            out = ["invoke", chosen_tool]
            if json_arg is not None:
                out.append(json_arg)
            elif target and not has_target_flag:
                spec = resolve_tool_spec(chosen_tool)
                field = spec.primary_target_field if spec else "target"
                out.append(json.dumps({field: target}))
            out.extend(clean_flags)
            if target and not has_scope_flag:
                out.extend(["--scope-target", target])
            return out

        return [subcommand, *clean_flags]

    def dropped_builtin_args(self, target: str, args: list[str]) -> list[str]:
        """Tokens the HexStrike sanitizer will discard (used by the runner's arg-drop ledger)."""
        try:
            clean = self._sanitize_hexstrike_args(target, args)
        except Exception:
            return []
        return [str(tok) for tok in args if str(tok) not in clean]

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        cli_args = self._sanitize_hexstrike_args(target, args)
        cmd = [sys.executable, "-m", self.module, *cli_args]

        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)

        hdir, py_bin, _srv = resolve_hexstrike_paths(tools_root=tools_root)
        env.setdefault("BH_HEXSTRIKE_DIR", str(hdir))
        env.setdefault("BH_HEXSTRIKE_PYTHON", str(py_bin))
        env.setdefault("BH_HEXSTRIKE_IDLE_TIMEOUT_S", str(DEFAULT_IDLE_TIMEOUT_S))
        return cmd, env
