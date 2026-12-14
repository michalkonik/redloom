"""Unified white-box source-code analyzer combining ``Vulnhuntr`` + ``Semgrep``.

Runs over a local repository or unpacked frontend sourcemap tree (e.g. ``<mission_dir>/src/``)
and combines:
1. ``semgrep --json`` — fast deterministic SAST across Python, JS/TS, Go, Java, PHP, Ruby.
2. ``vulnhuntr -r <src_dir> -l gpt`` — LLM-guided multi-file call-graph vulnerability
   hunter routed strictly to local ``llama-swap`` via ``OPENAI_BASE_URL`` / ``OPENAI_MODEL``.

Results from both engines are normalized to exact ``file:line`` references, deduplicated
by ``(normalized_path, line_bucket, vuln_class)``, and corroborated when both engines flag
the same sink — producing high-signal candidates ready for live verification in ``Shannon``
or ``http_repeater`` while preserving raw advisory leads for orchestrator interpretation.

Can be executed directly as ``python -m harness.adapters.whitebox_audit <src_dir>`` or
invoked through ``WhiteboxAuditAdapter`` (registered as ``whitebox_audit`` / ``vulnhuntr``).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from harness.adapters.surface import BuiltinProbeAdapter
from harness.core.host_doctor import probe_executable
from harness.models import RiskLevel

DEFAULT_LOCAL_API_BASE = "http://127.0.0.1:8080/v1"
DEFAULT_LOCAL_API_KEY = "local-llama-swap"
DEFAULT_VULNHUNTR_MODEL = "qwen3.8-flash-next-uncensored-2"

_SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}

_VULN_CLASS_CWE: dict[str, str] = {
    "sqli": "CWE-89",
    "sql_injection": "CWE-89",
    "xss": "CWE-79",
    "rce": "CWE-94",
    "command_injection": "CWE-78",
    "ssrf": "CWE-918",
    "lfi": "CWE-22",
    "path_traversal": "CWE-22",
    "afo": "CWE-22",
    "idor": "CWE-639",
    "bola": "CWE-639",
    "auth_bypass": "CWE-287",
    "ssti": "CWE-1336",
    "xxe": "CWE-611",
    "deserialization": "CWE-502",
    "open_redirect": "CWE-601",
    "hardcoded_secret": "CWE-798",
}

_VULNHUNTR_ANALYZING_RE = re.compile(r"^Analyzing\s+(.+?)\s*$", re.MULTILINE)
_VULNHUNTR_LINE_REF_RE = re.compile(r"(?:line\s+(\d+)|:(\d+)\b)", re.IGNORECASE)


def _canonical_vuln_class(raw: str) -> str:
    low = (raw or "").lower()
    if any(k in low for k in ("sql", "sqli")):
        return "sqli"
    if any(k in low for k in ("xss", "cross-site scripting", "innerhtml", "dangerouslysetinnerhtml")):
        return "xss"
    if any(k in low for k in ("command", "os.system", "subprocess", "shell", "cmdi")):
        return "command_injection"
    if any(k in low for k in ("rce", "code injection", "eval", "exec")):
        return "rce"
    if "ssrf" in low or "server-side request" in low:
        return "ssrf"
    if any(k in low for k in ("lfi", "afo", "path traversal", "directory traversal", "arbitrary file")):
        return "path_traversal"
    if any(k in low for k in ("idor", "bola", "object level", "insecure direct")):
        return "idor"
    if any(k in low for k in ("ssti", "template injection")):
        return "ssti"
    if "xxe" in low or "xml external" in low:
        return "xxe"
    if any(k in low for k in ("pickle", "deserializ", "yaml.load")):
        return "deserialization"
    if any(k in low for k in ("auth", "jwt", "bypass")):
        return "auth_bypass"
    if any(k in low for k in ("secret", "password", "token", "api_key")):
        return "hardcoded_secret"
    slug = re.sub(r"[^a-z0-9]+", "_", low).strip("_")
    return slug[:40] or "generic_sink"


def _normalize_rel_path(path_str: str, root_dir: Path) -> str:
    raw = (path_str or "").strip()
    if not raw:
        return ""
    p = Path(raw)
    try:
        if p.is_absolute():
            return str(p.resolve().relative_to(root_dir.resolve()))
    except Exception:
        pass
    return raw.lstrip("./")


def resolve_semgrep_binary(tools_root: Path | None = None) -> Path | None:
    root = (tools_root or Path("~/.tools")).expanduser()
    for cand in (root / "venvs" / "semgrep" / "bin" / "semgrep", root / "bin" / "semgrep"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("semgrep")
    return Path(found) if found else None


def resolve_vulnhuntr_binary(tools_root: Path | None = None) -> Path | None:
    root = (tools_root or Path("~/.tools")).expanduser()
    for cand in (root / "venvs" / "vulnhuntr" / "bin" / "vulnhuntr", root / "bin" / "vulnhuntr"):
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which("vulnhuntr")
    return Path(found) if found else None


def parse_semgrep_json(raw_stdout: str, root_dir: Path) -> list[dict[str, Any]]:
    """Parse ``semgrep --json`` output into normalized white-box sink candidates."""
    candidates: list[dict[str, Any]] = []
    if not raw_stdout.strip():
        return candidates
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError:
        return candidates

    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") or {}
        sev_raw = str(extra.get("severity", "WARNING")).upper()
        severity = "HIGH" if sev_raw in ("ERROR", "CRITICAL", "HIGH") else ("LOW" if sev_raw == "INFO" else "MEDIUM")
        rel_path = _normalize_rel_path(str(res.get("path", "")), root_dir)
        line = int((res.get("start") or {}).get("line", 0) or 0)
        rule_id = str(res.get("check_id", "semgrep-rule"))
        msg = str(extra.get("message", f"Semgrep matched {rule_id}")).strip()
        meta = extra.get("metadata") or {}
        cwe_list = meta.get("cwe") or []
        cwe = str(cwe_list[0]) if isinstance(cwe_list, list) and cwe_list else str(cwe_list or "")
        vuln_class = _canonical_vuln_class(f"{rule_id} {msg}")
        if not cwe:
            cwe = _VULN_CLASS_CWE.get(vuln_class, "CWE-20")
        cwe_code = re.search(r"CWE-\d+", cwe)
        cwe_norm = cwe_code.group(0) if cwe_code else cwe

        candidates.append(
            {
                "source": "semgrep",
                "file_path": rel_path,
                "line": line,
                "vuln_class": vuln_class,
                "rule_id": rule_id,
                "severity": severity,
                "confidence": 7 if severity == "HIGH" else 5,
                "cve_cwe": cwe_norm,
                "title": f"{rule_id} at {rel_path}:{line}" if line else f"{rule_id} in {rel_path}",
                "proof_summary": msg[:320],
            }
        )
    return candidates


def parse_vulnhuntr_output(raw_stdout: str, root_dir: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Parse ``vulnhuntr`` readable report output into (candidates, advisory_leads).

    Vulnhuntr prints sections per analyzed file with fields like ``vulnerability_types``,
    ``analysis``, ``poc``, ``confidence_score``, and ``File Path`` context snippets.
    High/medium confidence findings (>= 5) become ``candidates``; lower-confidence items
    (1-4) are preserved in ``advisory_leads`` so the orchestrator can still interpret them.
    """
    candidates: list[dict[str, Any]] = []
    advisory_leads: list[dict[str, Any]] = []
    if not raw_stdout.strip():
        return candidates, advisory_leads

    # Split into per-file sections introduced by "Analyzing <path>".
    matches = list(_VULNHUNTR_ANALYZING_RE.finditer(raw_stdout))
    sections: list[tuple[str, str]] = []
    if matches:
        for idx, m in enumerate(matches):
            start = m.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw_stdout)
            sections.append((m.group(1).strip(), raw_stdout[start:end]))
    else:
        sections.append(("", raw_stdout))

    for file_hint, body in sections:
        rel_path = _normalize_rel_path(file_hint, root_dir)
        conf_matches = re.findall(r"confidence_score:\s*\n?\s*(\d+)", body, re.IGNORECASE)
        confidence = int(conf_matches[-1]) if conf_matches else 0

        # Extract vulnerability_types block items ("  - LFI", "  - SQLI", etc.)
        vtypes: list[str] = []
        vt_block = re.search(
            r"vulnerability_types:\s*\n((?:\s*-\s*.+\n?)+)",
            body,
            re.IGNORECASE,
        )
        if vt_block:
            for ln in vt_block.group(1).splitlines():
                item = ln.strip().lstrip("-").strip()
                if item and item.lower() != "none":
                    vtypes.append(item)

        # Extract analysis summary block.
        analysis_match = re.search(
            r"analysis:\s*\n(.*?)(?:\n-{10,}|\npoc:|\nconfidence_score:|\Z)",
            body,
            re.IGNORECASE | re.DOTALL,
        )
        analysis_text = " ".join((analysis_match.group(1) if analysis_match else "").split())

        # Extract line number if mentioned in analysis or context snippets.
        line_num = 0
        line_m = _VULNHUNTR_LINE_REF_RE.search(analysis_text or body)
        if line_m:
            line_num = int(line_m.group(1) or line_m.group(2) or 0)

        if not vtypes and confidence <= 0:
            continue

        for vt in (vtypes or ["callgraph_sink"]):
            vclass = _canonical_vuln_class(vt)
            cwe = _VULN_CLASS_CWE.get(vclass, "CWE-20")
            severity = "CRITICAL" if confidence >= 9 else ("HIGH" if confidence >= 7 else ("MEDIUM" if confidence >= 5 else "LOW"))
            record = {
                "source": "vulnhuntr",
                "file_path": rel_path or "unknown",
                "line": line_num,
                "vuln_class": vclass,
                "rule_id": f"vulnhuntr:{vt}",
                "severity": severity,
                "confidence": confidence,
                "cve_cwe": cwe,
                "title": (
                    f"Vulnhuntr {vt} at {rel_path}:{line_num}"
                    if line_num
                    else f"Vulnhuntr {vt} in {rel_path or 'repo'}"
                ),
                "proof_summary": (analysis_text or f"Vulnhuntr flagged {vt} (confidence {confidence}/10)")[:360],
            }
            if confidence >= 5:
                candidates.append(record)
            else:
                advisory_leads.append(record)

    return candidates, advisory_leads


def deduplicate_whitebox_findings(raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge Semgrep + Vulnhuntr candidates on ``(file_path, line_bucket, vuln_class)``.

    When both engines flag the same file/line-window/vuln_class, the merged candidate
    receives ``sources: ["semgrep", "vulnhuntr"]``, boosted confidence, and a combined
    ``file:line`` asset ready for downstream ``Shannon`` or ``http_repeater`` verification.
    """
    merged: dict[tuple[str, int, str], dict[str, Any]] = {}

    for item in raw_items:
        fpath = str(item.get("file_path") or "unknown").strip()
        line = int(item.get("line") or 0)
        # Group lines within a 5-line window (and merge line=0 file-level hits into existing same-file/class hits).
        line_bucket = line // 5 if line > 0 else 0
        vclass = str(item.get("vuln_class") or "generic_sink")
        key = (fpath, line_bucket, vclass)

        # If a file-level hit (line=0) matches an existing exact-line hit for same file & class, merge into it.
        if line_bucket == 0:
            existing_key = next((k for k in merged if k[0] == fpath and k[2] == vclass), None)
            if existing_key is not None:
                key = existing_key
        else:
            zero_key = (fpath, 0, vclass)
            if zero_key in merged and key not in merged:
                merged[key] = merged.pop(zero_key)
                merged[key]["line"] = line
                merged[key]["affected_asset"] = f"{fpath}:{line}"

        src = str(item.get("source") or "sast")
        if key not in merged:
            asset = f"{fpath}:{line}" if line > 0 else fpath
            merged[key] = {
                "verifier_type": "whitebox_callgraph_sink" if src == "vulnhuntr" else "secret_or_sast_match",
                "title": str(item.get("title") or f"{vclass} at {asset}"),
                "severity": str(item.get("severity") or "MEDIUM").upper(),
                "cve_cwe": str(item.get("cve_cwe") or _VULN_CLASS_CWE.get(vclass, "CWE-20")),
                "affected_asset": asset,
                "file_path": fpath,
                "line": line,
                "vuln_class": vclass,
                "rule_id": str(item.get("rule_id") or vclass),
                "sources": [src],
                "corroborated": False,
                "confidence": int(item.get("confidence") or 5),
                "recommended_next_tools": ["shannon", "http_repeater"],
                "proof_summary": str(item.get("proof_summary") or ""),
            }
        else:
            cur = merged[key]
            if src not in cur["sources"]:
                cur["sources"].append(src)
                cur["corroborated"] = len(cur["sources"]) >= 2
                cur["verifier_type"] = "whitebox_callgraph_sink"
                cur["confidence"] = min(10, max(cur["confidence"], int(item.get("confidence") or 5)) + 2)
            # Keep highest severity and exact non-zero line number.
            new_sev = str(item.get("severity") or "MEDIUM").upper()
            if _SEVERITY_RANK.get(new_sev, 0) > _SEVERITY_RANK.get(cur["severity"], 0):
                cur["severity"] = new_sev
            if cur["line"] == 0 and line > 0:
                cur["line"] = line
                cur["affected_asset"] = f"{fpath}:{line}"
            extra_summary = str(item.get("proof_summary") or "").strip()
            if extra_summary and extra_summary not in cur["proof_summary"]:
                cur["proof_summary"] = f"{cur['proof_summary']} | {src}: {extra_summary}"[:500]

    ordered = sorted(
        merged.values(),
        key=lambda x: (-int(x["corroborated"]), -_SEVERITY_RANK.get(x["severity"], 0), -x["confidence"], x["affected_asset"]),
    )
    return ordered


def run_whitebox_audit(
    src_dir: Path,
    *,
    mode: str = "both",
    analyze_subpath: str = "",
    semgrep_config: str = "auto",
    timeout_s: int = 90,
    tools_root: Path | None = None,
    api_base: str = "",
    api_key: str = "",
    model: str = "",
) -> dict[str, Any]:
    """Run unified Semgrep + Vulnhuntr static analysis over ``src_dir``."""
    t0 = time.monotonic()
    root_dir = src_dir.expanduser().resolve()
    if not root_dir.exists():
        return {
            "ok": False,
            "error": f"Source directory does not exist: {root_dir}",
            "candidate_findings": [],
            "signals": {"src_dir": str(root_dir), "engines_run": []},
            "summary_text": f"whitebox_audit failed: source path {root_dir} does not exist.",
        }

    engines_run: list[str] = []
    engine_errors: dict[str, str] = {}
    semgrep_items: list[dict[str, Any]] = []
    vulnhuntr_items: list[dict[str, Any]] = []
    advisory_leads: list[dict[str, Any]] = []
    vulnhuntr_skipped_reason = ""

    # 1. Semgrep deterministic SAST
    if mode in ("both", "semgrep-only"):
        sg_bin = resolve_semgrep_binary(tools_root)
        if sg_bin is None:
            engine_errors["semgrep"] = "semgrep binary not found"
        else:
            target_path = root_dir / analyze_subpath if analyze_subpath else root_dir
            sg_cmd = [str(sg_bin), "scan", "--json", "--quiet", "--config", semgrep_config, str(target_path)]
            try:
                proc = subprocess.run(
                    sg_cmd,
                    capture_output=True,
                    text=True,
                    timeout=max(15, min(timeout_s, 60)),
                    check=False,
                    stdin=subprocess.DEVNULL,
                )
                engines_run.append("semgrep")
                semgrep_items = parse_semgrep_json(proc.stdout, root_dir)
                if proc.returncode not in (0, 1) and not semgrep_items:
                    engine_errors["semgrep"] = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:240]
            except subprocess.TimeoutExpired:
                engine_errors["semgrep"] = "semgrep timed out"
            except Exception as exc:
                engine_errors["semgrep"] = str(exc)

    # 2. Vulnhuntr LLM-guided call-graph analysis (routed strictly to local llama-swap)
    if mode in ("both", "vulnhuntr-only"):
        vh_bin = resolve_vulnhuntr_binary(tools_root)
        has_py_files = any(root_dir.rglob("*.py")) if root_dir.is_dir() else root_dir.suffix == ".py"
        if not has_py_files:
            # Deterministic skip reason regardless of binary presence (language not supported).
            vulnhuntr_skipped_reason = "no_python_files"
        elif vh_bin is None:
            engine_errors["vulnhuntr"] = "vulnhuntr binary not found"
        else:
            vh_env = dict(os.environ)
            resolved_base = (
                api_base
                or vh_env.get("OPENAI_API_BASE")
                or vh_env.get("OPENAI_BASE_URL")
                or DEFAULT_LOCAL_API_BASE
            )
            resolved_key = api_key or vh_env.get("OPENAI_API_KEY") or DEFAULT_LOCAL_API_KEY
            resolved_model = (
                model
                or vh_env.get("HARNESS_LLM_MODEL")
                or vh_env.get("OPENAI_MODEL")
                or DEFAULT_VULNHUNTR_MODEL
            )
            vh_env["OPENAI_BASE_URL"] = resolved_base
            vh_env["OPENAI_API_BASE"] = resolved_base
            vh_env["OPENAI_API_KEY"] = resolved_key
            vh_env["OPENAI_MODEL"] = resolved_model

            vh_cmd = [str(vh_bin), "-r", str(root_dir), "-l", "gpt"]
            if analyze_subpath:
                vh_cmd.extend(["-a", analyze_subpath])
            remaining_t = max(15, int(timeout_s - (time.monotonic() - t0)))
            try:
                proc = subprocess.run(
                    vh_cmd,
                    capture_output=True,
                    text=True,
                    timeout=remaining_t,
                    check=False,
                    env=vh_env,
                    stdin=subprocess.DEVNULL,
                )
                engines_run.append("vulnhuntr")
                vh_cands, vh_leads = parse_vulnhuntr_output(proc.stdout, root_dir)
                vulnhuntr_items = vh_cands
                advisory_leads.extend(vh_leads)
                if proc.returncode != 0 and not vh_cands and not vh_leads:
                    engine_errors["vulnhuntr"] = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:240]
            except subprocess.TimeoutExpired:
                engine_errors["vulnhuntr"] = f"vulnhuntr timed out after {remaining_t}s"
            except Exception as exc:
                engine_errors["vulnhuntr"] = str(exc)

    deduped = deduplicate_whitebox_findings([*semgrep_items, *vulnhuntr_items])
    corroborated_count = sum(1 for item in deduped if item.get("corroborated"))
    file_line_refs = [item["affected_asset"] for item in deduped]
    handoff_targets = [
        {
            "affected_asset": item["affected_asset"],
            "vuln_class": item["vuln_class"],
            "severity": item["severity"],
            "sources": item["sources"],
            "recommended_next_tools": item["recommended_next_tools"],
        }
        for item in deduped[:15]
    ]

    elapsed = round(time.monotonic() - t0, 2)
    return {
        "ok": bool(engines_run) or bool(deduped),
        "candidate_findings": deduped,
        "signals": {
            "src_dir": str(root_dir),
            "mode": mode,
            "engines_run": engines_run,
            "engine_errors": engine_errors,
            "vulnhuntr_skipped_reason": vulnhuntr_skipped_reason,
            "semgrep_count": len(semgrep_items),
            "vulnhuntr_count": len(vulnhuntr_items),
            "deduplicated_count": len(deduped),
            "corroborated_count": corroborated_count,
            "file_line_refs": file_line_refs[:50],
            "shannon_handoff_targets": handoff_targets,
            "advisory_leads": advisory_leads[:25],
            "duration_s": elapsed,
        },
        "summary_text": (
            f"whitebox_audit ({'+'.join(engines_run) or 'none'}) on {root_dir.name}: "
            f"{len(deduped)} deduplicated finding(s) ({corroborated_count} corroborated by both engines, "
            f"{len(advisory_leads)} advisory lead(s)) in {elapsed:.1f}s."
        ),
    }


class WhiteboxAuditAdapter(BuiltinProbeAdapter):
    """Unified white-box source analyzer combining ``Vulnhuntr`` (local LLM) + ``Semgrep``."""

    module = "harness.adapters.whitebox_audit"
    name = "whitebox_audit"
    aliases = ("vulnhuntr", "whitebox", "sast_callgraph", "semgrep_vulnhuntr")
    layer = "sast"
    default_risk = RiskLevel.PASSIVE
    is_heavy = True
    role_key = "vulnhuntr"

    allowed_value_flags = ("--mode", "--analyze", "--config", "--timeout", "--model", "--api-base", "--tools-root")
    allowed_bool_flags = ()

    def binary_available(self, tools_root: Path | None = None) -> bool:
        vh = resolve_vulnhuntr_binary(tools_root)
        sg = resolve_semgrep_binary(tools_root)
        vh_ok = bool(vh and probe_executable([str(vh)], probe_flags=("--help",))[0])
        sg_ok = bool(sg and probe_executable([str(sg)], probe_flags=("--version", "--help"))[0])
        return vh_ok or sg_ok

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
            if not tok:
                i += 1
                continue
            if tok in ("-a", "--analyze") and i + 1 < len(args):
                clean.extend(["--analyze", str(args[i + 1])])
                i += 2
                continue
            if tok in ("-c", "--config") and i + 1 < len(args):
                clean.extend(["--config", str(args[i + 1])])
                i += 2
                continue
            if tok in self.allowed_value_flags and i + 1 < len(args):
                clean.extend([tok, str(args[i + 1])])
                i += 2
                continue
            if any(tok.startswith(f + "=") for f in self.allowed_value_flags):
                clean.append(tok)
                i += 1
                continue
            if tok in ("both", "semgrep-only", "vulnhuntr-only"):
                clean.extend(["--mode", tok])
                i += 1
                continue
            if tok.startswith("-"):
                i += 2 if (i + 1 < len(args) and not str(args[i + 1]).startswith("-")) else 1
                continue
            i += 1

        if tools_root is not None and "--tools-root" not in clean:
            clean.extend(["--tools-root", str(Path(tools_root).expanduser())])

        cmd = [sys.executable, "-m", self.module, target, *clean]

        env = dict(os.environ)
        overrides = dict(env_overrides or {})
        env.update(overrides)

        # Bridge harness LLM router config strictly to Vulnhuntr's local OpenAI-compatible env vars.
        api_base = overrides.get("OPENAI_API_BASE") or env.get("OPENAI_BASE_URL") or DEFAULT_LOCAL_API_BASE
        api_key = overrides.get("OPENAI_API_KEY") or env.get("OPENAI_API_KEY") or DEFAULT_LOCAL_API_KEY
        model = overrides.get("HARNESS_LLM_MODEL") or env.get("OPENAI_MODEL") or DEFAULT_VULNHUNTR_MODEL
        env["OPENAI_BASE_URL"] = api_base
        env["OPENAI_API_BASE"] = api_base
        env["OPENAI_API_KEY"] = api_key
        env["OPENAI_MODEL"] = model
        return cmd, env


def _build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Unified Vulnhuntr + Semgrep white-box source analyzer")
    parser.add_argument("src_dir", help="Path to local source directory (e.g. <mission_dir>/src)")
    parser.add_argument("--mode", choices=("both", "semgrep-only", "vulnhuntr-only"), default="both")
    parser.add_argument("--analyze", default="", help="Optional subpath or file inside src_dir")
    parser.add_argument("--config", default="auto", help="Semgrep rule config (default: auto)")
    parser.add_argument("--timeout", type=int, default=90, help="Total time budget in seconds")
    parser.add_argument("--model", default="", help="Local LLM model ID for Vulnhuntr")
    parser.add_argument("--api-base", default="", help="Local OpenAI-compatible API base URL")
    parser.add_argument("--tools-root", default="", help="Override ~/.tools directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_cli_parser().parse_args(argv)
    result = run_whitebox_audit(
        Path(args.src_dir),
        mode=args.mode,
        analyze_subpath=args.analyze,
        semgrep_config=args.config,
        timeout_s=args.timeout,
        tools_root=Path(args.tools_root) if args.tools_root else None,
        api_base=args.api_base,
        model=args.model,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
