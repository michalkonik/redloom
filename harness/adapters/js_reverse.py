"""JS Bundle & SourceMap Reverse Engineer ToolAdapter (TASK-12)."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from harness.adapters.base import ToolAdapter
from harness.models import RiskLevel, StructuredToolResult


class JsReverseAdapter(ToolAdapter):
    """Downloads and analyzes SPA JS bundles & sourcemaps to uncover hidden routes, gates, configs & DOM sinks."""

    name = "js_reverse"
    aliases = ("js_bundle_reverse", "sourcemap_reverse", "js_re", "js_analyzer")
    layer = "web_spa"
    default_risk = RiskLevel.LOW
    binary_name = "python3"

    ALLOWED_VALUE_FLAGS: tuple[str, ...] = (
        "--mission-id",
        "--mission-dir",
        "--account",
        "--script-url",
        "--max-bundles",
        "--max-bundle-bytes",
        "--max-sourcemap-bytes",
        "--rate-limit-ms",
        "--timeout-s",
    )
    ALLOWED_BOOL_FLAGS: tuple[str, ...] = (
        "--no-probe-maps",
        "--no-probe-manifests",
        "--include-node-modules",
        "--no-api-graph",
        "--insecure",
    )

    def binary_available(self, tools_root: Path | None = None) -> bool:
        return True

    def to_stealth_args(self, args: list[str]) -> list[str]:
        out = list(args)
        if "--rate-limit-ms" not in out:
            out.extend(["--rate-limit-ms", "250"])
        if "--max-bundles" not in out:
            out.extend(["--max-bundles", "30"])
        return out

    def build_command(
        self,
        target: str,
        args: list[str],
        *,
        tools_root: Path | None = None,
        env_overrides: dict[str, str] | None = None,
    ) -> tuple[list[str], dict[str, str]]:
        clean: list[str] = []
        i = 0
        while i < len(args):
            tok = str(args[i]).strip()
            low = tok.lower()
            if low in ("--url", "--target", "-u"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            if low in self.ALLOWED_BOOL_FLAGS:
                if low not in clean:
                    clean.append(low)
                i += 1
                continue
            if low in self.ALLOWED_VALUE_FLAGS and i + 1 < len(args):
                clean.extend([low, str(args[i + 1])])
                i += 2
                continue
            if any(low.startswith(f + "=") for f in self.ALLOWED_VALUE_FLAGS):
                clean.append(tok)
                i += 1
                continue
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            i += 1

        env = dict(os.environ)
        if env_overrides:
            env.update(env_overrides)

        cmd = [sys.executable, "-m", "harness.tools.js_reverse", "analyze", target, *clean]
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
        err_cls = self.classify_error(exit_code, stdout, stderr, timed_out)
        parsed: dict[str, Any] = {}
        raw = (stdout or "").strip()
        if raw:
            idx = raw.find("{")
            if idx >= 0:
                try:
                    obj = json.loads(raw[idx:])
                    if isinstance(obj, dict):
                        parsed = obj
                except ValueError:
                    parsed = {}

        if not parsed:
            summary = (stderr or stdout or "js_reverse produced no structured output").strip()[:300]
            return StructuredToolResult(
                tool_name=self.name,
                target=target,
                args=args,
                exit_code=exit_code,
                duration_s=duration_s,
                raw_stdout=(stdout or "")[:2000],
                raw_stderr=(stderr or "")[:2000],
                error_kind=err_cls or ("TOOL_CRASH" if exit_code != 0 else ""),
                summary_text=summary,
                signals={"raw": raw[:2000]},
            )

        stats = parsed.get("stats") or {}
        routes = parsed.get("api_routes") or []
        gql_ops = parsed.get("graphql_operations") or []
        gates = parsed.get("client_gates") or []
        configs = parsed.get("exposed_configs") or []
        sinks = parsed.get("dom_sinks") or []
        api_graph = parsed.get("api_graph") or {}

        discovered_endpoints: list[str] = []
        seen_ep: set[str] = set()
        for r in routes:
            if isinstance(r, dict):
                ep = f"{r.get('method', 'GET')} {r.get('path', '')}".strip()
                if ep and ep not in seen_ep:
                    seen_ep.add(ep)
                    discovered_endpoints.append(ep)

        summary = (
            f"JS reverse analyzed {stats.get('bundles_analyzed', 0)} bundle(s), "
            f"unpacked {stats.get('sourcemaps_unpacked', 0)} sourcemap(s) "
            f"({stats.get('unpacked_files', 0)} source file(s)), "
            f"extracted {stats.get('api_routes', len(routes))} API route(s), "
            f"{stats.get('graphql_operations', len(gql_ops))} GraphQL op(s), "
            f"{stats.get('client_gates', len(gates))} client gate(s), "
            f"{stats.get('exposed_configs', len(configs))} exposed config(s), "
            f"{stats.get('dom_sinks', len(sinks))} DOM sink(s)."
        )
        if api_graph.get("routes_merged"):
            summary += f" API graph: +{api_graph['routes_merged']} JS route(s)."

        return StructuredToolResult(
            tool_name=self.name,
            target=target,
            args=args,
            exit_code=exit_code,
            duration_s=duration_s,
            raw_stdout=raw[:2000],
            raw_stderr=(stderr or "")[:2000],
            artifact_path=str(parsed.get("artifact_path") or ""),
            discovered_endpoints=discovered_endpoints[:150],
            error_kind=err_cls,
            summary_text=summary,
            signals={
                "stats": stats,
                "unpacked_source_dir": parsed.get("unpacked_source_dir", ""),
                "unpacked_files_sample": (parsed.get("unpacked_files") or [])[:25],
                "graphql_operations": gql_ops[:30],
                "client_gates": gates[:30],
                "exposed_configs": configs[:30],
                "dom_sinks": sinks[:30],
                "api_graph": api_graph,
                "skipped_out_of_scope": (parsed.get("skipped_out_of_scope") or [])[:20],
            },
        )
