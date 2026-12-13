"""Managed loopback-only control plane for HexStrike AI (0x4m4/hexstrike-ai).

Bridges ``~/.tools/src/hexstrike-ai`` (``hexstrike_server.py`` + its own ``.venv``)
as an on-demand, loopback-only (``127.0.0.1``) sub-harness behind ``bounties-hunter``'s
tool contract:

- **Strict loopback binding:** Upstream ``hexstrike_server.py`` binds ``0.0.0.0`` when
  executed directly. ``hexstrikectl`` imports ``hexstrike_server.app`` inside the
  HexStrike virtualenv and serves it via Werkzeug strictly on ``127.0.0.1:<port>``
  with an in-process idle auto-shutdown watchdog (default 10 minutes) so it never
  exposes a network listener or leaks RAM when idle.
- **ResourceGuard RAM gate:** Refuses to spawn a new server when host RAM is in
  ``ORANGE`` or ``RED`` watermark.
- **Hard ScopeGuard enforcement:** Every target parameter inside ``json_args`` is
  extracted and validated through ``ScopeGuard.check()`` *before* any HTTP request
  is forwarded to ``hexstrike_server.py``. Dangerous arbitrary-exec endpoints
  (``/api/command``, ``/api/python/*``, ``/api/files/*``, ``metasploit``) are excluded
  by a curated tool allowlist.
- **Orchestrator-friendly output normalization:** Emits structured ``candidate_findings``
  for concrete vulnerabilities while preserving advisory workflows, tool recommendations,
  target profiles, and raw output excerpts in ``signals`` so the orchestrator has full
  context to interpret results and chain follow-up tools.

CLI usage::

    python -m harness.tools.hexstrikectl health [--start | --no-start] [--port PORT]
    python -m harness.tools.hexstrikectl list-tools [--category CAT]
    python -m harness.tools.hexstrikectl invoke <tool> [json_args] [--scope-file PATH | --scope-target TARGET]
    python -m harness.tools.hexstrikectl stop
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import psutil
import yaml

from harness.config import ResourceGuardConfig
from harness.core.resource_guard import ResourceGuard, default_memory_reader
from harness.models import Allowlist, ResourceState
from harness.policy.audit import AuditLogger
from harness.policy.scope_guard import ScopeGuard


DEFAULT_IDLE_TIMEOUT_S = 600
DEFAULT_REQUEST_TIMEOUT_S = 90
DEFAULT_STARTUP_TIMEOUT_S = 25.0
DEFAULT_STATE_DIR = Path(tempfile.gettempdir()) / "bounties-hunter-hexstrike"
DEFAULT_HEXSTRIKE_DIR = Path("~/.tools/src/hexstrike-ai").expanduser()

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)

_TARGET_FIELD_NAMES = frozenset(
    {
        "target",
        "url",
        "target_url",
        "base_url",
        "endpoint",
        "schema_url",
        "domain",
        "host",
        "ip",
        "cidr",
        "targets",
        "urls",
        "hosts",
        "domains",
        "endpoints",
    }
)


@dataclass(frozen=True)
class CuratedToolSpec:
    """Metadata and HTTP route mapping for an allowlisted HexStrike endpoint."""

    name: str
    path: str
    category: str
    description: str
    primary_target_field: str = "target"
    method: str = "POST"
    risk_level: str = "LOW"
    intrusive: bool = False
    requires_target: bool = True
    binary_hint: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "method": self.method,
            "category": self.category,
            "description": self.description,
            "primary_target_field": self.primary_target_field,
            "risk_level": self.risk_level,
            "intrusive": self.intrusive,
            "requires_target": self.requires_target,
            "binary_hint": self.binary_hint,
        }


CURATED_TOOLS: dict[str, CuratedToolSpec] = {
    # --- Intelligence & Planning (Passive / Advisory) ---
    "analyze_target": CuratedToolSpec(
        name="analyze_target",
        path="/api/intelligence/analyze-target",
        category="intelligence",
        description="Profile target type, attack surface, technologies, and risk posture using HexStrike's decision engine.",
        primary_target_field="target",
        risk_level="PASSIVE",
    ),
    "select_tools": CuratedToolSpec(
        name="select_tools",
        path="/api/intelligence/select-tools",
        category="intelligence",
        description="Recommend prioritized tools for a target and objective (comprehensive, quick, stealth).",
        primary_target_field="target",
        risk_level="PASSIVE",
    ),
    "detect_technologies": CuratedToolSpec(
        name="detect_technologies",
        path="/api/intelligence/technology-detection",
        category="intelligence",
        description="Identify technology stack and technology-specific testing focus areas.",
        primary_target_field="target",
        risk_level="PASSIVE",
    ),
    "create_attack_chain": CuratedToolSpec(
        name="create_attack_chain",
        path="/api/intelligence/create-attack-chain",
        category="intelligence",
        description="Generate a multi-stage attack-chain hypothesis for orchestrator evaluation.",
        primary_target_field="target",
        risk_level="PASSIVE",
    ),
    # --- Bug Bounty Workflows (Advisory Plans) ---
    "recon_workflow": CuratedToolSpec(
        name="recon_workflow",
        path="/api/bugbounty/reconnaissance-workflow",
        category="workflow",
        description="Build a structured bug-bounty reconnaissance workflow plan for a scoped domain.",
        primary_target_field="domain",
        risk_level="PASSIVE",
    ),
    "vuln_hunting_workflow": CuratedToolSpec(
        name="vuln_hunting_workflow",
        path="/api/bugbounty/vulnerability-hunting-workflow",
        category="workflow",
        description="Build a prioritized vulnerability-hunting workflow tailored to target scope.",
        primary_target_field="domain",
        risk_level="PASSIVE",
    ),
    "business_logic_workflow": CuratedToolSpec(
        name="business_logic_workflow",
        path="/api/bugbounty/business-logic-workflow",
        category="workflow",
        description="Generate business-logic testing hypotheses and abuse-case checklists.",
        primary_target_field="domain",
        risk_level="PASSIVE",
    ),
    "osint_workflow": CuratedToolSpec(
        name="osint_workflow",
        path="/api/bugbounty/osint-workflow",
        category="workflow",
        description="Build a passive OSINT collection plan for a scoped domain.",
        primary_target_field="domain",
        risk_level="PASSIVE",
    ),
    # --- Web & API Security Tools (Scoped Active) ---
    "httpx": CuratedToolSpec(
        name="httpx",
        path="/api/tools/httpx",
        category="web",
        description="Probe HTTP/HTTPS endpoints for live status, titles, and tech fingerprints.",
        primary_target_field="target",
        risk_level="LOW",
        binary_hint="httpx",
    ),
    "katana": CuratedToolSpec(
        name="katana",
        path="/api/tools/katana",
        category="web",
        description="Crawl web targets with JS-aware endpoint discovery.",
        primary_target_field="url",
        risk_level="LOW",
        binary_hint="katana",
    ),
    "subfinder": CuratedToolSpec(
        name="subfinder",
        path="/api/tools/subfinder",
        category="recon",
        description="Passive subdomain discovery for an allowlisted domain.",
        primary_target_field="domain",
        risk_level="PASSIVE",
        binary_hint="subfinder",
    ),
    "wafw00f": CuratedToolSpec(
        name="wafw00f",
        path="/api/tools/wafw00f",
        category="web",
        description="Detect Web Application Firewalls protecting the target.",
        primary_target_field="target",
        risk_level="LOW",
        binary_hint="wafw00f",
    ),
    "arjun": CuratedToolSpec(
        name="arjun",
        path="/api/tools/arjun",
        category="web",
        description="Discover hidden HTTP query/body parameters on scoped endpoints.",
        primary_target_field="url",
        risk_level="LOW",
        binary_hint="arjun",
    ),
    "nuclei": CuratedToolSpec(
        name="nuclei",
        path="/api/tools/nuclei",
        category="web",
        description="Run Nuclei vulnerability templates against a scoped target.",
        primary_target_field="target",
        risk_level="LOW",
        binary_hint="nuclei",
    ),
    "ffuf": CuratedToolSpec(
        name="ffuf",
        path="/api/tools/ffuf",
        category="web",
        description="Fast web path/parameter fuzzing against a scoped URL.",
        primary_target_field="url",
        risk_level="LOW",
        binary_hint="ffuf",
    ),
    "dalfox": CuratedToolSpec(
        name="dalfox",
        path="/api/tools/dalfox",
        category="web",
        description="XSS parameter analysis and verification against a scoped URL.",
        primary_target_field="url",
        risk_level="INTRUSIVE",
        intrusive=True,
        binary_hint="dalfox",
    ),
    "graphql_scanner": CuratedToolSpec(
        name="graphql_scanner",
        path="/api/tools/graphql_scanner",
        category="api",
        description="Audit GraphQL endpoint for introspection exposure, query depth, and mutation surface.",
        primary_target_field="endpoint",
        risk_level="LOW",
    ),
    "jwt_analyzer": CuratedToolSpec(
        name="jwt_analyzer",
        path="/api/tools/jwt_analyzer",
        category="api",
        description="Inspect JWT header/payload/algorithm posture (alg:none, weak secret indicators, claims).",
        primary_target_field="target_url",
        risk_level="PASSIVE",
        requires_target=False,
    ),
    "api_schema_analyzer": CuratedToolSpec(
        name="api_schema_analyzer",
        path="/api/tools/api_schema_analyzer",
        category="api",
        description="Fetch and audit an OpenAPI/Swagger/GraphQL schema URL for security issues.",
        primary_target_field="schema_url",
        risk_level="LOW",
    ),
    "api_fuzzer": CuratedToolSpec(
        name="api_fuzzer",
        path="/api/tools/api_fuzzer",
        category="api",
        description="Probe scoped API endpoints across HTTP methods for auth/method anomalies.",
        primary_target_field="base_url",
        risk_level="INTRUSIVE",
        intrusive=True,
    ),
    # --- Network & Infrastructure Tools (Scoped Active) ---
    "nmap": CuratedToolSpec(
        name="nmap",
        path="/api/tools/nmap",
        category="network",
        description="Port and service enumeration on an allowlisted host or CIDR.",
        primary_target_field="target",
        risk_level="LOW",
        binary_hint="nmap",
    ),
    "nikto": CuratedToolSpec(
        name="nikto",
        path="/api/tools/nikto",
        category="web",
        description="Web server misconfiguration and dangerous-file scanner.",
        primary_target_field="target",
        risk_level="LOW",
        binary_hint="nikto",
    ),
}

TOOL_ALIASES: dict[str, str] = {
    "analyze-target": "analyze_target",
    "select-tools": "select_tools",
    "technology-detection": "detect_technologies",
    "detect-technologies": "detect_technologies",
    "create-attack-chain": "create_attack_chain",
    "reconnaissance-workflow": "recon_workflow",
    "recon-workflow": "recon_workflow",
    "vulnerability-hunting-workflow": "vuln_hunting_workflow",
    "vuln-hunting-workflow": "vuln_hunting_workflow",
    "business-logic-workflow": "business_logic_workflow",
    "osint-workflow": "osint_workflow",
    "graphql-scanner": "graphql_scanner",
    "jwt-analyzer": "jwt_analyzer",
    "api-schema-analyzer": "api_schema_analyzer",
    "api-fuzzer": "api_fuzzer",
}


# Inline Python bootstrap executed inside ~/.tools/src/hexstrike-ai/.venv/bin/python.
# Strictly binds Werkzeug to 127.0.0.1 and auto-shuts down after idle_timeout_s seconds.
_LOOPBACK_SERVER_BOOTSTRAP = r"""
import os
import signal
import sys
import threading
import time
from flask import request as flask_request
from werkzeug.serving import make_server

hexstrike_dir = sys.argv[1]
port = int(sys.argv[2])
idle_timeout_s = max(5, int(sys.argv[3]))

sys.path.insert(0, hexstrike_dir)
import hexstrike_server

app = hexstrike_server.app
last_activity = [time.monotonic()]
stop_event = threading.Event()

@app.before_request
def _bh_track_activity():
    # Allow passive health checks to opt out of resetting the idle timer via ?touch=0.
    if flask_request.path == "/health" and flask_request.args.get("touch") == "0":
        return
    last_activity[0] = time.monotonic()

server = make_server("127.0.0.1", port, app, threaded=True)

def _shutdown_server(reason: str) -> None:
    if stop_event.is_set():
        return
    stop_event.set()
    sys.stderr.write(f"[hexstrikectl-server] shutting down: {reason}\n")
    sys.stderr.flush()
    threading.Thread(target=server.shutdown, daemon=True).start()

def _sig_handler(signum, _frame):
    _shutdown_server(f"signal {signum}")

signal.signal(signal.SIGTERM, _sig_handler)
signal.signal(signal.SIGINT, _sig_handler)

def _idle_watchdog():
    check_interval = min(1.0, max(0.2, idle_timeout_s / 10.0))
    while not stop_event.wait(check_interval):
        if time.monotonic() - last_activity[0] >= idle_timeout_s:
            _shutdown_server(f"idle timeout ({idle_timeout_s}s)")
            break

threading.Thread(target=_idle_watchdog, daemon=True).start()
sys.stderr.write(f"[hexstrikectl-server] listening strictly on 127.0.0.1:{port} (idle_timeout={idle_timeout_s}s)\n")
sys.stderr.flush()
try:
    server.serve_forever()
finally:
    server.server_close()
"""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def resolve_hexstrike_paths(
    tools_root: Path | None = None,
    hexstrike_dir: Path | None = None,
    python_bin: Path | None = None,
) -> tuple[Path, Path, Path]:
    """Return ``(hexstrike_dir, venv_python, server_script)``."""
    if hexstrike_dir is not None:
        hdir = Path(hexstrike_dir).expanduser()
    elif os.environ.get("BH_HEXSTRIKE_DIR", "").strip():
        hdir = Path(os.environ["BH_HEXSTRIKE_DIR"].strip()).expanduser()
    elif tools_root is not None:
        hdir = Path(tools_root).expanduser() / "src" / "hexstrike-ai"
    else:
        hdir = DEFAULT_HEXSTRIKE_DIR

    if python_bin is not None:
        py = Path(python_bin).expanduser()
    elif os.environ.get("BH_HEXSTRIKE_PYTHON", "").strip():
        py = Path(os.environ["BH_HEXSTRIKE_PYTHON"].strip()).expanduser()
    else:
        py = hdir / ".venv" / "bin" / "python"

    server_script = hdir / "hexstrike_server.py"
    return hdir, py, server_script


def resolve_state_dir(
    state_dir: str | Path | None = None,
    mission_dir: str | Path | None = None,
) -> Path:
    if state_dir:
        path = Path(state_dir).expanduser()
    elif mission_dir:
        path = Path(mission_dir).expanduser() / "hexstrike"
    elif os.environ.get("BH_HEXSTRIKE_STATE_DIR", "").strip():
        path = Path(os.environ["BH_HEXSTRIKE_STATE_DIR"].strip()).expanduser()
    else:
        path = DEFAULT_STATE_DIR
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_tool_spec(tool_name: str) -> CuratedToolSpec | None:
    key = tool_name.strip().lower()
    key = TOOL_ALIASES.get(key, key)
    return CURATED_TOOLS.get(key)


def allocate_loopback_port() -> int:
    """Bind an ephemeral TCP socket on 127.0.0.1 and return an available port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    # Reap exited direct child processes so zombies are not misreported as alive.
    try:
        waited_pid, _status = os.waitpid(pid, os.WNOHANG)
        if waited_pid == pid:
            return False
    except ChildProcessError:
        pass
    except OSError:
        pass
    try:
        proc = psutil.Process(pid)
        if proc.status() == psutil.STATUS_ZOMBIE:
            return False
        return proc.is_running()
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return False
    except psutil.AccessDenied:
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False


def _validate_loopback_url(url: str) -> str:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("http", "https") or host not in _LOOPBACK_HOSTS:
        raise ValueError(f"HexStrike bridge strictly requires loopback URL, got '{url}'")
    return url.rstrip("/")


def _http_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    timeout: float = DEFAULT_REQUEST_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    body = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(resp.status)
            raw = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        raw = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
    try:
        parsed = json.loads(raw) if raw.strip() else {}
        if not isinstance(parsed, dict):
            parsed = {"data": parsed}
    except json.JSONDecodeError:
        parsed = {"raw_text": raw[:4000]}
    return status, parsed


def _build_tools_path_env(base_env: dict[str, str], tools_root: Path | None = None) -> dict[str, str]:
    """Augment PATH with ~/.tools/bin and ~/.tools/venvs/*/bin so HexStrike finds host tools."""
    env = dict(base_env)
    root = Path(tools_root).expanduser() if tools_root else Path("~/.tools").expanduser()
    extra_dirs: list[str] = []
    bin_dir = root / "bin"
    if bin_dir.is_dir():
        extra_dirs.append(str(bin_dir))
    venvs_dir = root / "venvs"
    if venvs_dir.is_dir():
        for venv_bin in sorted(venvs_dir.glob("*/bin")):
            if venv_bin.is_dir():
                extra_dirs.append(str(venv_bin))
    if extra_dirs:
        existing = env.get("PATH", "")
        env["PATH"] = os.pathsep.join(extra_dirs + ([existing] if existing else []))
    return env


def build_allowlist_from_file(scope_file: str | Path) -> Allowlist:
    path = Path(scope_file).expanduser()
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Scope file '{path}' must contain a YAML/JSON mapping")
    return Allowlist.from_dict(raw)


def build_allowlist_for_target(target: str, *, allow_intrusive: bool = False) -> Allowlist:
    """Synthesize a strict single-target Allowlist when no scope file is passed."""
    clean = target.strip()
    urls: list[str] = []
    hosts: list[str] = []
    domains: list[str] = []
    cidrs: list[str] = []

    if "://" in clean:
        urls.append(clean)
        parsed = urlparse(clean)
        if parsed.hostname:
            hosts.append(parsed.hostname.lower())
    else:
        host_part = clean.split("/")[0].split(":")[0].strip().lower()
        is_cidr = False
        if "/" in clean:
            try:
                ipaddress.ip_network(clean, strict=False)
                cidrs.append(clean)
                is_cidr = True
            except ValueError:
                pass
        if not is_cidr and host_part:
            try:
                ipaddress.ip_address(host_part)
                hosts.append(host_part)
            except ValueError:
                hosts.append(host_part)
                if "." in host_part:
                    domains.append(host_part)

    return Allowlist(
        mission_id="hexstrikectl",
        owner_type="self_owned",
        urls=urls,
        hosts=hosts,
        domains=domains,
        cidrs=cidrs,
        allow_intrusive=allow_intrusive,
        non_destructive_only=True,
    )


def extract_targets_and_arg_tokens(
    payload: dict[str, Any],
    spec: CuratedToolSpec,
) -> tuple[list[str], list[str]]:
    """Extract all candidate network targets and raw arg strings from tool JSON params."""
    targets: list[str] = []
    arg_tokens: list[str] = []

    def _add_target(val: str) -> None:
        v = val.strip()
        if v and v not in targets:
            targets.append(v)

    def _walk(obj: Any, key_hint: str = "") -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                _walk(v, str(k).strip().lower())
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, key_hint)
        elif isinstance(obj, str):
            text = obj.strip()
            if not text:
                return
            arg_tokens.append(text)
            if key_hint in _TARGET_FIELD_NAMES or key_hint == spec.primary_target_field:
                # For `endpoints` lists (relative paths like "/api/users"), only treat as target if full URL/host.
                if key_hint == "endpoints" and text.startswith("/"):
                    return
                _add_target(text)
            else:
                # Also catch embedded URLs inside auxiliary parameters (e.g., additional_args).
                for match in _URL_RE.findall(text):
                    _add_target(match.rstrip(".,);'\""))

    _walk(payload)
    return targets, arg_tokens


def enforce_scope_for_payload(
    spec: CuratedToolSpec,
    payload: dict[str, Any],
    scope_guard: ScopeGuard,
) -> tuple[bool, str, list[str]]:
    """Validate every target and arg in ``payload`` through ``ScopeGuard`` before forwarding."""
    targets, arg_tokens = extract_targets_and_arg_tokens(payload, spec)
    if spec.requires_target and not targets:
        return (
            False,
            f"Tool '{spec.name}' requires a target parameter ('{spec.primary_target_field}') for ScopeGuard validation",
            [],
        )

    # Even for target-optional tools (like jwt_analyzer decoding a token offline),
    # still run destructive-arg validation and validate any target URL if supplied.
    if not targets:
        destructive_reason = scope_guard._check_destructive_args(arg_tokens)
        if destructive_reason:
            return False, destructive_reason, []
        return True, "No network target supplied; passive offline payload validated", []

    checked: list[str] = []
    for target in targets:
        decision = scope_guard.check(
            tool=f"hexstrike:{spec.name}",
            target=target,
            args=arg_tokens,
            intrusive=spec.intrusive,
        )
        if not decision.allowed:
            return False, f"ScopeGuard denied target '{target}': {decision.reason}", checked
        checked.append(decision.normalized_target or target)
    return True, f"ScopeGuard allowed {len(checked)} target(s)", checked


def _normalize_severity(raw: Any) -> str:
    sev = str(raw or "info").strip().lower()
    if sev in ("critical", "high", "medium", "low", "info"):
        return sev
    if sev in ("severe", "crit"):
        return "critical"
    if sev in ("moderate", "med", "warning", "warn"):
        return "medium"
    return "info"


def normalize_hexstrike_response(
    spec: CuratedToolSpec,
    payload: dict[str, Any],
    http_status: int,
    response_body: dict[str, Any],
) -> dict[str, Any]:
    """Normalize HexStrike JSON output into bounties-hunter's structured contract.

    Concrete vulnerabilities become ``candidate_findings`` while advisory plans,
    tool recommendations, target profiles, and raw output excerpts are preserved
    in ``signals`` so the orchestrator can interpret them freely.
    """
    primary_target = str(
        payload.get(spec.primary_target_field)
        or payload.get("target")
        or payload.get("url")
        or payload.get("domain")
        or payload.get("endpoint")
        or payload.get("base_url")
        or payload.get("schema_url")
        or ""
    ).strip()

    ok = 200 <= http_status < 300 and not response_body.get("error")
    if response_body.get("success") is False:
        ok = False

    candidate_findings: list[dict[str, Any]] = []
    signals: dict[str, Any] = {
        "hexstrike_tool": spec.name,
        "hexstrike_category": spec.category,
        "hexstrike_route": spec.path,
        "http_status": http_status,
    }

    # 1. Structured vulnerabilities list (graphql_scanner, jwt_analyzer, api_schema_analyzer, etc.)
    vulns = response_body.get("vulnerabilities")
    if isinstance(vulns, list):
        for item in vulns:
            if isinstance(item, dict):
                title = str(
                    item.get("title")
                    or item.get("type")
                    or item.get("name")
                    or item.get("issue")
                    or f"HexStrike {spec.name} finding"
                ).strip()
                desc = str(
                    item.get("description")
                    or item.get("details")
                    or item.get("evidence")
                    or title
                ).strip()
                candidate_findings.append(
                    {
                        "title": title,
                        "severity": _normalize_severity(item.get("severity") or item.get("risk")),
                        "asset": str(item.get("endpoint") or item.get("url") or primary_target or "target"),
                        "category": spec.category,
                        "source": "hexstrike_ai",
                        "evidence": desc[:1000],
                        "verifier": "hexstrike_signal",
                        "details": item,
                    }
                )
            elif isinstance(item, str) and item.strip():
                candidate_findings.append(
                    {
                        "title": item.strip()[:160],
                        "severity": "medium",
                        "asset": primary_target or "target",
                        "category": spec.category,
                        "source": "hexstrike_ai",
                        "evidence": item.strip()[:1000],
                        "verifier": "hexstrike_signal",
                    }
                )

    # 2. Preserve rich advisory/interpretive fields for the orchestrator.
    for src_key, sig_key in (
        ("target_profile", "hexstrike_target_profile"),
        ("selected_tools", "hexstrike_selected_tools"),
        ("recommendations", "hexstrike_recommendations"),
        ("tech_recommendations", "hexstrike_tech_recommendations"),
        ("attack_vectors", "hexstrike_attack_vectors"),
        ("attack_chain", "hexstrike_attack_chain"),
        ("workflow", "hexstrike_workflow"),
        ("tests_performed", "hexstrike_tests_performed"),
        ("token_info", "hexstrike_token_info"),
        ("results", "hexstrike_results"),
    ):
        val = response_body.get(src_key)
        if val not in (None, "", [], {}):
            signals[sig_key] = val

    stdout_text = str(response_body.get("stdout") or "").strip()
    stderr_text = str(response_body.get("stderr") or "").strip()
    if stdout_text:
        signals["hexstrike_stdout_excerpt"] = stdout_text[:4000]
        signals["hexstrike_stdout_lines"] = len(stdout_text.splitlines())
    if stderr_text:
        signals["hexstrike_stderr_excerpt"] = stderr_text[:1500]
    if response_body.get("error"):
        signals["hexstrike_error"] = str(response_body["error"])[:1000]

    # Build concise human-readable summary.
    if not ok:
        err_msg = response_body.get("error") or response_body.get("stderr") or f"HTTP {http_status}"
        summary = f"HexStrike '{spec.name}' failed: {str(err_msg)[:200]}"
    elif candidate_findings:
        summary = (
            f"HexStrike '{spec.name}' completed on {primary_target or 'target'} "
            f"with {len(candidate_findings)} candidate finding(s)"
        )
    elif stdout_text:
        summary = (
            f"HexStrike '{spec.name}' completed on {primary_target or 'target'} "
            f"({len(stdout_text.splitlines())} stdout line(s) for orchestrator review)"
        )
    else:
        summary = f"HexStrike '{spec.name}' completed on {primary_target or 'target'}"

    raw_excerpt = json.dumps(response_body, default=str)[:4000]
    return {
        "ok": ok,
        "subcommand": "invoke",
        "tool": spec.name,
        "category": spec.category,
        "target": primary_target,
        "summary": summary,
        "candidate_findings": candidate_findings,
        "signals": signals,
        "raw_response_excerpt": raw_excerpt,
    }


class HexStrikeController:
    """Lifecycle manager and scoped loopback client for ``hexstrike_server.py``."""

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        mission_dir: str | Path | None = None,
        tools_root: Path | None = None,
        hexstrike_dir: Path | None = None,
        python_bin: Path | None = None,
        idle_timeout_s: int = DEFAULT_IDLE_TIMEOUT_S,
        memory_reader: Callable[[], tuple[float, float, float]] = default_memory_reader,
        base_url_override: str | None = None,
    ) -> None:
        self.state_dir = resolve_state_dir(state_dir=state_dir, mission_dir=mission_dir)
        self.daemon_file = self.state_dir / "daemon.json"
        self.log_file = self.state_dir / "hexstrike_server.log"
        self.audit_log = self.state_dir / "scope_audit.jsonl"
        self.tools_root = Path(tools_root).expanduser() if tools_root else None
        self.hexstrike_dir, self.python_bin, self.server_script = resolve_hexstrike_paths(
            tools_root=self.tools_root,
            hexstrike_dir=hexstrike_dir,
            python_bin=python_bin,
        )
        self.idle_timeout_s = max(5, int(idle_timeout_s))
        self._memory_reader = memory_reader
        env_base = os.environ.get("BH_HEXSTRIKE_BASE_URL", "").strip()
        raw_override = base_url_override or env_base or None
        self.base_url_override = _validate_loopback_url(raw_override) if raw_override else None

    def _read_state(self) -> dict[str, Any] | None:
        if not self.daemon_file.exists():
            return None
        try:
            data = json.loads(self.daemon_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def _write_state(self, state: dict[str, Any]) -> None:
        tmp = self.daemon_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
        tmp.replace(self.daemon_file)

    def _clear_state(self) -> None:
        try:
            self.daemon_file.unlink(missing_ok=True)
        except OSError:
            pass

    def _probe_health(self, base_url: str, *, touch: bool = False, timeout: float = 4.0) -> tuple[bool, dict[str, Any]]:
        suffix = "" if touch else "?touch=0"
        try:
            status, data = _http_json(f"{base_url}/health{suffix}", method="GET", timeout=timeout)
            return status == 200, data
        except Exception as exc:
            return False, {"error": str(exc)}

    def _check_ram_gate(self) -> tuple[bool, dict[str, Any]]:
        guard = ResourceGuard(ResourceGuardConfig(), memory_reader=self._memory_reader)
        snap = guard.sample_memory()
        allowed = snap.state not in (ResourceState.ORANGE, ResourceState.RED)
        return allowed, snap.to_dict()

    def ensure_running(self, *, port: int | None = None, startup_timeout_s: float = DEFAULT_STARTUP_TIMEOUT_S) -> dict[str, Any]:
        """Return running loopback server info, starting it on demand if needed."""
        if self.base_url_override:
            healthy, health_data = self._probe_health(self.base_url_override, touch=False)
            if not healthy:
                return {
                    "ok": False,
                    "running": False,
                    "base_url": self.base_url_override,
                    "summary": f"Override HexStrike server at {self.base_url_override} is not reachable",
                    "health": health_data,
                }
            return {
                "ok": True,
                "running": True,
                "managed": False,
                "base_url": self.base_url_override,
                "health": health_data,
            }

        # Reuse healthy existing managed daemon.
        state = self._read_state()
        if state and _pid_alive(state.get("pid")):
            base_url = _validate_loopback_url(f"http://127.0.0.1:{int(state['port'])}")
            healthy, health_data = self._probe_health(base_url, touch=False)
            if healthy:
                return {
                    "ok": True,
                    "running": True,
                    "managed": True,
                    "reused": True,
                    "pid": state["pid"],
                    "host": "127.0.0.1",
                    "port": int(state["port"]),
                    "base_url": base_url,
                    "idle_timeout_s": state.get("idle_timeout_s", self.idle_timeout_s),
                    "health": health_data,
                }
            # Stale or wedged process — clean up before restarting.
            self.stop()

        # Verify installation files exist before spawning.
        if not self.python_bin.exists():
            return {
                "ok": False,
                "running": False,
                "summary": f"HexStrike virtualenv python not found at {self.python_bin}",
            }
        if not self.server_script.exists():
            return {
                "ok": False,
                "running": False,
                "summary": f"HexStrike server script not found at {self.server_script}",
            }

        # Enforce ResourceGuard RAM gate before spawning a new daemon.
        ram_ok, ram_snap = self._check_ram_gate()
        if not ram_ok:
            return {
                "ok": False,
                "running": False,
                "blocked_by_resources": True,
                "resource_snapshot": ram_snap,
                "summary": (
                    f"ResourceGuard blocked HexStrike startup: host RAM state is {ram_snap['state']} "
                    f"({ram_snap['available_gb']} GiB available, {ram_snap['used_pct']}% used)"
                ),
            }

        chosen_port = int(port) if port else allocate_loopback_port()
        base_url = f"http://127.0.0.1:{chosen_port}"
        env = _build_tools_path_env(dict(os.environ), tools_root=self.tools_root)
        env["PYTHONUNBUFFERED"] = "1"

        log_fh = open(self.log_file, "a", encoding="utf-8")
        try:
            proc = subprocess.Popen(
                [
                    str(self.python_bin),
                    "-c",
                    _LOOPBACK_SERVER_BOOTSTRAP,
                    str(self.hexstrike_dir),
                    str(chosen_port),
                    str(self.idle_timeout_s),
                ],
                cwd=str(self.state_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=log_fh,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        deadline = time.monotonic() + startup_timeout_s
        last_health: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                log_tail = ""
                try:
                    log_tail = self.log_file.read_text(encoding="utf-8", errors="replace")[-1200:]
                except OSError:
                    pass
                return {
                    "ok": False,
                    "running": False,
                    "summary": f"HexStrike server exited early (code {proc.returncode})",
                    "log_tail": log_tail,
                }
            healthy, last_health = self._probe_health(base_url, touch=False, timeout=2.0)
            if healthy:
                now = _utc_now()
                new_state = {
                    "pid": proc.pid,
                    "host": "127.0.0.1",
                    "port": chosen_port,
                    "base_url": base_url,
                    "started_at": now,
                    "last_used_at": now,
                    "idle_timeout_s": self.idle_timeout_s,
                    "log_file": str(self.log_file),
                    "hexstrike_dir": str(self.hexstrike_dir),
                }
                self._write_state(new_state)
                return {
                    "ok": True,
                    "running": True,
                    "managed": True,
                    "reused": False,
                    "pid": proc.pid,
                    "host": "127.0.0.1",
                    "port": chosen_port,
                    "base_url": base_url,
                    "idle_timeout_s": self.idle_timeout_s,
                    "resource_snapshot": ram_snap,
                    "health": last_health,
                }
            time.sleep(0.25)

        # Startup timed out — terminate child cleanly.
        self._terminate_pid(proc.pid)
        return {
            "ok": False,
            "running": False,
            "summary": f"Timed out waiting {startup_timeout_s}s for HexStrike server on {base_url}",
            "last_health": last_health,
        }

    def health(self, *, start: bool = False, port: int | None = None) -> dict[str, Any]:
        if start:
            res = self.ensure_running(port=port)
            res["subcommand"] = "health"
            if res.get("ok") and not res.get("summary"):
                res["summary"] = f"HexStrike loopback server healthy at {res['base_url']}"
            return res

        if self.base_url_override:
            healthy, health_data = self._probe_health(self.base_url_override, touch=False)
            return {
                "ok": healthy,
                "subcommand": "health",
                "running": healthy,
                "managed": False,
                "base_url": self.base_url_override,
                "health": health_data,
                "summary": (
                    f"HexStrike loopback server healthy at {self.base_url_override}"
                    if healthy
                    else f"HexStrike server at {self.base_url_override} is not reachable"
                ),
            }

        state = self._read_state()
        if not state or not _pid_alive(state.get("pid")):
            self._clear_state()
            return {
                "ok": True,
                "subcommand": "health",
                "running": False,
                "managed": True,
                "summary": "HexStrike loopback server is idle (stopped); will auto-start on demand.",
            }

        base_url = _validate_loopback_url(f"http://127.0.0.1:{int(state['port'])}")
        healthy, health_data = self._probe_health(base_url, touch=False)
        return {
            "ok": healthy,
            "subcommand": "health",
            "running": healthy,
            "managed": True,
            "pid": state["pid"],
            "host": "127.0.0.1",
            "port": int(state["port"]),
            "base_url": base_url,
            "idle_timeout_s": state.get("idle_timeout_s", self.idle_timeout_s),
            "health": health_data,
            "summary": (
                f"HexStrike loopback server healthy at {base_url} (pid {state['pid']})"
                if healthy
                else f"HexStrike daemon pid {state['pid']} did not respond on {base_url}"
            ),
        }

    def list_tools(self, *, category: str | None = None) -> dict[str, Any]:
        cat_filter = category.strip().lower() if category else ""
        # Check if server is already running (without starting it) to annotate tool availability.
        live_status: dict[str, bool] = {}
        h = self.health(start=False)
        if h.get("running") and isinstance(h.get("health"), dict):
            raw_tools = h["health"].get("tools_status")
            if isinstance(raw_tools, dict):
                live_status = {str(k).lower(): bool(v) for k, v in raw_tools.items()}

        tools: list[dict[str, Any]] = []
        for spec in CURATED_TOOLS.values():
            if cat_filter and spec.category.lower() != cat_filter:
                continue
            entry = spec.to_dict()
            if spec.binary_hint and live_status:
                entry["host_binary_available"] = live_status.get(spec.binary_hint.lower())
            tools.append(entry)

        return {
            "ok": True,
            "subcommand": "list-tools",
            "count": len(tools),
            "categories": sorted({s.category for s in CURATED_TOOLS.values()}),
            "server_running": bool(h.get("running")),
            "tools": tools,
            "summary": f"{len(tools)} curated HexStrike tool(s) available via managed loopback bridge",
            "signals": {"hexstrike_curated_tools": [t["name"] for t in tools]},
            "candidate_findings": [],
        }

    def invoke(
        self,
        tool_name: str,
        params: dict[str, Any] | None = None,
        *,
        scope_guard: ScopeGuard,
        target_hint: str | None = None,
        timeout: float = DEFAULT_REQUEST_TIMEOUT_S,
        port: int | None = None,
    ) -> dict[str, Any]:
        spec = resolve_tool_spec(tool_name)
        if spec is None:
            return {
                "ok": False,
                "subcommand": "invoke",
                "tool": tool_name,
                "blocked_by_allowlist": True,
                "summary": (
                    f"Tool '{tool_name}' is not in the curated HexStrike allowlist. "
                    f"Run `hexstrikectl list-tools` to inspect allowed specialist tools."
                ),
                "candidate_findings": [],
                "signals": {"hexstrike_error": "tool_not_allowlisted"},
            }

        payload = dict(params or {})
        if target_hint and spec.primary_target_field not in payload:
            # Fill primary target field if none of the known target keys were provided.
            if not any(k in payload for k in _TARGET_FIELD_NAMES):
                payload[spec.primary_target_field] = target_hint.strip()

        # 1. Hard ScopeGuard enforcement BEFORE starting server or forwarding request.
        allowed, reason, checked_targets = enforce_scope_for_payload(spec, payload, scope_guard)
        if not allowed:
            return {
                "ok": False,
                "subcommand": "invoke",
                "tool": spec.name,
                "blocked_by_scope": True,
                "summary": f"ScopeGuard blocked HexStrike '{spec.name}': {reason}",
                "candidate_findings": [],
                "signals": {
                    "hexstrike_tool": spec.name,
                    "blocked_by_scope": True,
                    "scope_reason": reason,
                },
            }

        # 2. Ensure managed loopback server is running (RAM-gated).
        srv = self.ensure_running(port=port)
        if not srv.get("ok"):
            return {
                "ok": False,
                "subcommand": "invoke",
                "tool": spec.name,
                "blocked_by_resources": bool(srv.get("blocked_by_resources")),
                "summary": srv.get("summary", "Failed to start HexStrike loopback server"),
                "candidate_findings": [],
                "signals": {"hexstrike_tool": spec.name, "startup_error": srv},
            }

        base_url = _validate_loopback_url(str(srv["base_url"]))
        url = f"{base_url}{spec.path}"
        try:
            http_status, response_body = _http_json(
                url,
                method=spec.method,
                payload=payload if spec.method.upper() != "GET" else None,
                timeout=timeout,
            )
        except Exception as exc:
            return {
                "ok": False,
                "subcommand": "invoke",
                "tool": spec.name,
                "summary": f"HexStrike HTTP call to {spec.path} failed: {exc}",
                "candidate_findings": [],
                "signals": {"hexstrike_tool": spec.name, "hexstrike_error": str(exc)},
            }

        # Update last_used_at in daemon state file.
        state = self._read_state()
        if state:
            state["last_used_at"] = _utc_now()
            self._write_state(state)

        normalized = normalize_hexstrike_response(spec, payload, http_status, response_body)
        normalized["signals"]["scope_validated_targets"] = checked_targets
        normalized["base_url"] = base_url
        return normalized

    @staticmethod
    def _terminate_pid(pid: int, grace_s: float = 3.0) -> bool:
        if not _pid_alive(pid):
            return True
        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGTERM)
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                return True

        deadline = time.monotonic() + grace_s
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(0.1)

        try:
            pgid = os.getpgid(pid)
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        return not _pid_alive(pid)

    def stop(self) -> dict[str, Any]:
        state = self._read_state()
        if not state:
            return {
                "ok": True,
                "subcommand": "stop",
                "stopped": False,
                "summary": "HexStrike loopback server was not running.",
                "candidate_findings": [],
                "signals": {"hexstrike_stopped": False},
            }
        pid = state.get("pid")
        was_alive = _pid_alive(pid)
        terminated = self._terminate_pid(int(pid)) if was_alive and pid else True
        self._clear_state()
        return {
            "ok": terminated,
            "subcommand": "stop",
            "stopped": bool(was_alive and terminated),
            "pid": pid,
            "summary": (
                f"Stopped HexStrike loopback server (pid {pid})"
                if was_alive and terminated
                else f"Cleaned up stale HexStrike state (pid {pid} was not running)"
            ),
            "candidate_findings": [],
            "signals": {"hexstrike_stopped": bool(was_alive and terminated), "pid": pid},
        }


def _build_scope_guard_from_args(
    args: argparse.Namespace,
    audit_path: Path,
    *,
    allow_intrusive: bool = False,
) -> ScopeGuard:
    audit = AuditLogger(audit_path)
    if getattr(args, "scope_file", None):
        allowlist = build_allowlist_from_file(args.scope_file)
    elif getattr(args, "scope_target", None):
        allowlist = build_allowlist_for_target(args.scope_target, allow_intrusive=allow_intrusive)
    elif getattr(args, "target", None):
        allowlist = build_allowlist_for_target(args.target, allow_intrusive=allow_intrusive)
    else:
        raise ValueError(
            "ScopeGuard requires --scope-file <allowlist> or --scope-target <target> before invoking HexStrike tools"
        )
    return ScopeGuard(allowlist, audit)


def _parse_json_args(raw_json: str | None) -> dict[str, Any]:
    if not raw_json or not raw_json.strip():
        return {}
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict):
        raise ValueError("json_args must be a JSON object")
    return parsed


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hexstrikectl",
        description="Managed loopback-only bridge for HexStrike AI (127.0.0.1 + ScopeGuard + ResourceGuard).",
    )
    sub = parser.add_subparsers(dest="subcommand", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--state-dir", default=None, help="Directory for daemon.json, logs, and scope audit")
        p.add_argument("--mission-dir", default=None, help="Mission directory (stores state under <mission_dir>/hexstrike)")
        p.add_argument("--port", type=int, default=None, help="Optional fixed loopback port (default: ephemeral)")
        p.add_argument(
            "--idle-timeout",
            type=int,
            default=int(os.environ.get("BH_HEXSTRIKE_IDLE_TIMEOUT_S", str(DEFAULT_IDLE_TIMEOUT_S))),
            help=f"Idle auto-shutdown timeout in seconds (default: {DEFAULT_IDLE_TIMEOUT_S})",
        )

    p_health = sub.add_parser("health", help="Check loopback HexStrike server health (optionally starting it)")
    _add_common(p_health)
    p_health.add_argument("--start", action="store_true", help="Start loopback server on demand if not running")
    p_health.add_argument("--no-start", action="store_true", help="Report status without starting server")

    p_list = sub.add_parser("list-tools", help="List curated HexStrike specialist tools")
    _add_common(p_list)
    p_list.add_argument("--category", default=None, help="Filter by category (intelligence, workflow, web, api, recon, network)")

    p_invoke = sub.add_parser("invoke", help="Invoke a curated HexStrike tool with ScopeGuard enforcement")
    _add_common(p_invoke)
    p_invoke.add_argument("tool", help="Curated HexStrike tool name (see list-tools)")
    p_invoke.add_argument("json_args", nargs="?", default=None, help="JSON object of tool arguments")
    p_invoke.add_argument("--args-json", default=None, help="Alternative flag for JSON object of tool arguments")
    p_invoke.add_argument("--target", default=None, help="Optional target convenience parameter")
    p_invoke.add_argument("--scope-file", default=None, help="Path to YAML/JSON mission Allowlist for ScopeGuard")
    p_invoke.add_argument("--scope-target", default=None, help="Single authorized target for ScopeGuard")
    p_invoke.add_argument("--allow-intrusive", action="store_true", help="Allow intrusive curated tools when using --scope-target")
    p_invoke.add_argument("--timeout", type=float, default=DEFAULT_REQUEST_TIMEOUT_S, help="HTTP request timeout in seconds")

    p_stop = sub.add_parser("stop", help="Stop the managed HexStrike loopback server cleanly")
    _add_common(p_stop)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    ctrl = HexStrikeController(
        state_dir=args.state_dir,
        mission_dir=args.mission_dir,
        idle_timeout_s=args.idle_timeout,
    )

    if args.subcommand == "health":
        start_flag = bool(args.start and not args.no_start)
        result = ctrl.health(start=start_flag, port=args.port)
    elif args.subcommand == "list-tools":
        result = ctrl.list_tools(category=args.category)
    elif args.subcommand == "stop":
        result = ctrl.stop()
    elif args.subcommand == "invoke":
        raw_json = args.args_json if args.args_json is not None else args.json_args
        try:
            params = _parse_json_args(raw_json)
            scope_guard = _build_scope_guard_from_args(
                args,
                ctrl.audit_log,
                allow_intrusive=bool(args.allow_intrusive),
            )
        except Exception as exc:
            result = {
                "ok": False,
                "subcommand": "invoke",
                "tool": args.tool,
                "summary": f"Invalid hexstrikectl invoke arguments: {exc}",
                "candidate_findings": [],
                "signals": {"hexstrike_error": str(exc)},
            }
            print(json.dumps(result, indent=2))
            return 2

        result = ctrl.invoke(
            args.tool,
            params,
            scope_guard=scope_guard,
            target_hint=args.target or args.scope_target,
            timeout=args.timeout,
            port=args.port,
        )
    else:
        parser.error(f"Unknown subcommand: {args.subcommand}")
        return 2

    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
