"""Host machine diagnostic probe for new-machine onboarding and capability auditing.

Detects OS, CPU, RAM, disk headroom, GPUs, wireless interfaces, local LLM endpoints,
container runtime, developer toolchains, and every Section 7 security assessment tool.
"""

from __future__ import annotations

import os
import platform
import shlex
import shutil
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

import httpx
import psutil

from harness.models import utc_now_iso

TOOL_STATE_READY = "READY"
TOOL_STATE_BROKEN = "BROKEN"
TOOL_STATE_MISSING = "MISSING"

# Crash/broken-runtime signatures that invalidate a probe even if a tool prints text or exits 0.
_BROKEN_OUTPUT_SIGNATURES: tuple[str, ...] = (
    "traceback (most recent call last):",
    "modulenotfounderror:",
    "importerror:",
    "syntaxerror:",
    "err_module_not_found",
    "cannot find module",
    "command not found",
    "cannot execute binary file",
    "exec format error",
    "error while loading shared libraries",
    "bad interpreter",
    "no such file or directory",
)

# Help/usage markers that indicate a CLI responded cleanly even when it exits 1/2 on --help.
_USAGE_OUTPUT_MARKERS: tuple[str, ...] = (
    "usage:",
    "options:",
    "flags:",
    "commands:",
    "--help",
    " -h",
    "version",
)

_PROBE_CACHE_LOCK = threading.Lock()
_PROBE_CACHE: dict[tuple[str, ...], tuple[bool, str, str, str]] = {}
_KALI_BINS_CACHE: dict[tuple[str, ...], dict[str, bool]] = {}


def clear_probe_cache() -> None:
    """Clear process-wide executable health probe caches (used on explicit refresh or in tests)."""
    with _PROBE_CACHE_LOCK:
        _PROBE_CACHE.clear()
        _KALI_BINS_CACHE.clear()


def _extract_meaningful_line(text: str, *, prefer_error: bool = False) -> str:
    """Pick the most informative single line from stdout/stderr for diagnostics."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if not lines:
        return ""
    if prefer_error:
        for ln in reversed(lines):
            low = ln.lower()
            if any(
                tok in low
                for tok in (
                    "error",
                    "exception",
                    "not found",
                    "missing",
                    "denied",
                    "cannot",
                    "failed",
                    "invalid",
                    "no module",
                )
            ):
                return ln[:240]
        return lines[-1][:240]
    for ln in lines:
        if set(ln) <= {"#", "*", "=", "-", "_", " "}:
            continue
        return ln[:160]
    return lines[0][:160]


def _has_broken_signature(text: str) -> bool:
    low = (text or "").lower()
    return any(sig in low for sig in _BROKEN_OUTPUT_SIGNATURES)


def _looks_like_usage(text: str) -> bool:
    low = (text or "").lower()
    return bool(low.strip()) and any(m in low for m in _USAGE_OUTPUT_MARKERS)


def probe_executable(
    base_cmd: Sequence[str],
    *,
    probe_flags: tuple[str, ...] = ("--version", "--help"),
    timeout_s: float = 5.0,
    refresh: bool = False,
) -> tuple[bool, str, str, str]:
    """Actively verify that an executable/script runs cleanly via a fast health probe.

    Returns ``(ok, probe_command, probe_output, error)``. Results are cached per process
    and can be invalidated via ``refresh=True`` or ``clear_probe_cache()``.
    """
    cmd_tuple = tuple(str(c) for c in base_cmd)
    cache_key = (*cmd_tuple, "::", *probe_flags)
    if not refresh:
        with _PROBE_CACHE_LOCK:
            cached = _PROBE_CACHE.get(cache_key)
            if cached is not None:
                return cached

    flags_to_try = probe_flags or ("--version", "--help")
    last_cmd_str = shlex.join(cmd_tuple)
    last_error = ""
    last_output = ""

    for flag in flags_to_try:
        full_cmd = [*cmd_tuple, flag]
        cmd_str = shlex.join(full_cmd)
        last_cmd_str = cmd_str
        try:
            proc = subprocess.run(
                full_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
                stdin=subprocess.DEVNULL,
            )
        except subprocess.TimeoutExpired:
            last_error = f"Probe timed out after {timeout_s:.1f}s ({cmd_str})"
            continue
        except PermissionError as exc:
            result = (False, cmd_str, "", f"Permission denied executing {cmd_tuple[0]}: {exc}")
            with _PROBE_CACHE_LOCK:
                _PROBE_CACHE[cache_key] = result
            return result
        except OSError as exc:
            result = (False, cmd_str, "", f"OS error executing {cmd_tuple[0]}: {exc}")
            with _PROBE_CACHE_LOCK:
                _PROBE_CACHE[cache_key] = result
            return result

        combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()
        if _has_broken_signature(combined):
            err_line = _extract_meaningful_line(combined, prefer_error=True)
            last_error = f"Probe failed (exit {proc.returncode}): {err_line}"
            last_output = err_line
            # Runtime crash (e.g. ModuleNotFoundError / ERR_MODULE_NOT_FOUND) won't be fixed by another flag.
            break

        if proc.returncode == 0:
            out_line = _extract_meaningful_line(combined, prefer_error=False) or "ok"
            result = (True, cmd_str, out_line, "")
            with _PROBE_CACHE_LOCK:
                _PROBE_CACHE[cache_key] = result
            return result

        if proc.returncode in (1, 2) and _looks_like_usage(combined):
            # Some CLI tools exit 1/2 when printing usage on --help; accept only on help flags
            # or if this is the final fallback flag.
            if flag in ("--help", "-h") or flag == flags_to_try[-1]:
                out_line = _extract_meaningful_line(combined, prefer_error=False) or "ok"
                result = (True, cmd_str, out_line, "")
                with _PROBE_CACHE_LOCK:
                    _PROBE_CACHE[cache_key] = result
                return result

        err_line = _extract_meaningful_line(combined, prefer_error=True)
        last_output = err_line
        last_error = (
            f"Probe exited with code {proc.returncode}: {err_line}"
            if err_line
            else f"Probe exited with code {proc.returncode}"
        )

    result = (False, last_cmd_str, last_output, last_error or "Health probe failed")
    with _PROBE_CACHE_LOCK:
        _PROBE_CACHE[cache_key] = result
    return result


@dataclass
class ToolHealthResult:
    """Three-state health verification result for a single tool or secondary harness."""

    status: str  # READY | BROKEN | MISSING
    location: str = ""
    probe_command: str = ""
    probe_output: str = ""
    error: str = ""

    @property
    def installed(self) -> bool:
        return self.status == TOOL_STATE_READY


@dataclass
class ToolSpec:
    name: str
    layer: str
    install_kind: str  # go | venv | git | binary | kali
    binary: str
    install_source: str
    optional: bool = False
    probe_args: tuple[str, ...] = ("--version", "--help")
    binary_aliases: tuple[str, ...] = ()
    src_entry: str = ""
    src_dir_aliases: tuple[str, ...] = ()


SECTION_7_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("subfinder", "web_recon", "go", "subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolSpec("httpx", "web_recon", "go", "httpx", "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolSpec("katana", "web_recon", "go", "katana", "github.com/projectdiscovery/katana/cmd/katana@latest"),
    ToolSpec("nuclei", "web_cve", "go", "nuclei", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ToolSpec("ffuf", "web_recon", "go", "ffuf", "github.com/ffuf/ffuf/v2@latest", probe_args=("-V", "-h")),
    ToolSpec("dalfox", "web_exploit", "go", "dalfox", "github.com/hahwul/dalfox/v2@latest", probe_args=("version", "--help")),
    ToolSpec("gitleaks", "secrets", "go", "gitleaks", "github.com/gitleaks/gitleaks/v8@latest", probe_args=("version", "--help")),
    ToolSpec("trivy", "host_cve", "binary", "trivy", "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh"),
    # TASK-18: OOB callback platform driven by harness/tools/oast_daemon.py.
    ToolSpec("interactsh-client", "blind_injection", "binary", "interactsh-client",
             "https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-client_1.4.1_linux_amd64.zip",
             probe_args=("-version", "-h")),
    ToolSpec("interactsh-server", "blind_injection", "binary", "interactsh-server",
             "https://github.com/projectdiscovery/interactsh/releases/download/v1.4.1/interactsh-server_1.4.1_linux_amd64.zip",
             probe_args=("-version", "-h"), optional=True),
    ToolSpec("sqlmap", "web_sqli", "venv", "sqlmap", "sqlmap"),
    ToolSpec("arjun", "web_recon", "venv", "arjun", "arjun", probe_args=("--help",)),
    ToolSpec("wafw00f", "web_recon", "venv", "wafw00f", "wafw00f"),
    ToolSpec("commix", "web_exploit", "git", "commix.py", "https://github.com/commixproject/commix.git", probe_args=("--version", "-h"), src_entry="commix.py"),
    ToolSpec("schemathesis", "web_api", "venv", "schemathesis", "schemathesis"),
    ToolSpec("mitmproxy", "http_proxy", "venv", "mitmdump", "mitmproxy"),
    ToolSpec("semgrep", "sast", "venv", "semgrep", "semgrep"),
    ToolSpec("impacket", "host_posture", "venv", "impacket-smbclient", "impacket", probe_args=("--help",), binary_aliases=("smbclient.py",)),
    ToolSpec("sherlock", "account_takeover", "venv", "sherlock", "sherlock-project"),
    ToolSpec("theharvester", "account_takeover", "venv", "theHarvester", "theHarvester @ git+https://github.com/laramies/theHarvester", probe_args=("--help",)),
    ToolSpec("netexec", "lan_shares", "venv", "nxc", "netexec @ git+https://github.com/Pennyw0rth/NetExec", probe_args=("--version", "--help")),
    ToolSpec("strix", "sub_harness", "venv", "strix", "strix-agent", probe_args=("--help", "--version")),
    ToolSpec("vulnhuntr", "sast", "venv", "vulnhuntr", "vulnhuntr @ git+https://github.com/protectai/vulnhuntr", probe_args=("--help",)),
    ToolSpec("jwt_tool", "http_proxy", "git", "jwt_tool.py", "https://github.com/ticarpi/jwt_tool.git", probe_args=("--help",), src_entry="jwt_tool.py"),
    ToolSpec("testssl.sh", "tls", "git", "testssl.sh", "https://github.com/drwetter/testssl.sh.git", probe_args=("--version", "--help"), src_entry="testssl.sh", src_dir_aliases=("testssl",)),
    ToolSpec("routersploit", "router", "git", "rsf.py", "https://github.com/threat9/routersploit.git", probe_args=("--help",), src_entry="rsf.py"),
    ToolSpec("stride-gpt", "threat_model", "venv", "stride-gpt", "https://github.com/mrwadams/stride-gpt.git", probe_args=("--help",)),
    ToolSpec("shannon", "sub_harness", "git", "shannon", "https://github.com/KeygraphHQ/shannon.git", probe_args=("--help", "--version"), src_entry="shannon"),
    ToolSpec("hexstrike-ai", "mcp", "git", "hexstrike_server.py", "https://github.com/0x4m4/hexstrike-ai.git", probe_args=("--help",), src_entry="hexstrike_server.py"),
    ToolSpec("pskracker", "wifi", "git", "pskracker", "https://github.com/soxrok2212/PSKracker.git", optional=True, probe_args=("-h",), src_entry="src/pskracker"),
    ToolSpec("nmap", "network", "kali", "nmap", "cybersec-kali"),
    ToolSpec("smbmap", "lan_shares", "kali", "smbmap", "cybersec-kali"),
    ToolSpec("bettercap", "lan_shares", "kali", "bettercap", "cybersec-kali"),
    ToolSpec("hcxdumptool", "wifi", "kali", "hcxdumptool", "cybersec-kali", optional=True),
    ToolSpec("wifite", "wifi", "kali", "wifite", "cybersec-kali", optional=True),
    ToolSpec("hashcat", "passwords", "kali", "hashcat", "cybersec-kali"),
    ToolSpec("binwalk", "firmware", "kali", "binwalk", "cybersec-kali"),
    ToolSpec("lynis", "host_cve", "kali", "lynis", "cybersec-kali"),
    ToolSpec("psql", "database", "kali", "psql", "cybersec-kali"),
    ToolSpec("redis-cli", "database", "kali", "redis-cli", "cybersec-kali"),
    ToolSpec("sqlite3", "database", "kali", "sqlite3", "cybersec-kali"),
)

DEFAULT_LLM_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("llama-swap", "http://127.0.0.1:8080/v1"),
    ("ollama", "http://127.0.0.1:11434/v1"),
    ("lm-studio", "http://127.0.0.1:1234/v1"),
    ("vllm-local", "http://127.0.0.1:8000/v1"),
)


@dataclass
class HostDiagnosis:
    diagnosed_at: str
    os_name: str
    os_release: str
    architecture: str
    cpu_count: int
    ram_total_gb: float
    ram_available_gb: float
    disk_free_gb: float
    gpus: list[str] = field(default_factory=list)
    wifi_monitor_capable: bool = False
    prereqs: dict[str, dict[str, Any]] = field(default_factory=dict)
    docker_daemon_ready: bool = False
    kali_image_present: bool = False
    detected_llm_endpoints: list[dict[str, Any]] = field(default_factory=list)
    tools: list[dict[str, Any]] = field(default_factory=list)
    installed_count: int = 0
    broken_count: int = 0
    missing_count: int = 0
    recommended_config: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "diagnosed_at": self.diagnosed_at,
            "os_name": self.os_name,
            "os_release": self.os_release,
            "architecture": self.architecture,
            "cpu_count": self.cpu_count,
            "ram_total_gb": round(self.ram_total_gb, 2),
            "ram_available_gb": round(self.ram_available_gb, 2),
            "disk_free_gb": round(self.disk_free_gb, 2),
            "gpus": self.gpus,
            "wifi_monitor_capable": self.wifi_monitor_capable,
            "prereqs": self.prereqs,
            "docker_daemon_ready": self.docker_daemon_ready,
            "kali_image_present": self.kali_image_present,
            "detected_llm_endpoints": self.detected_llm_endpoints,
            "tools": self.tools,
            "installed_count": self.installed_count,
            "broken_count": self.broken_count,
            "missing_count": self.missing_count,
            "recommended_config": self.recommended_config,
        }


class HostDoctor:
    """Inspects host resources, toolchains, local LLM servers, and Section 7 tool readiness."""

    def __init__(self, tools_root: str | Path = "~/.tools") -> None:
        self.tools_root = Path(tools_root).expanduser()

    @staticmethod
    def _augmented_path() -> str:
        home = Path.home()
        extra = [str(home / ".local/go/bin"), str(home / ".local/bin"), str(home / ".tools/bin")]
        cur = os.environ.get("PATH", "")
        parts = [p for p in extra if p not in cur.split(os.pathsep)]
        return os.pathsep.join(parts + ([cur] if cur else []))

    @classmethod
    def _cmd_version(cls, binary: str, flag: str = "--version") -> tuple[bool, str]:
        path = shutil.which(binary, path=cls._augmented_path())
        if not path:
            return False, ""
        try:
            proc = subprocess.run(
                [path, flag],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            first = ((proc.stdout or proc.stderr).strip().splitlines() or ["present"])[0][:100]
            return True, first
        except Exception:
            return True, path

    @staticmethod
    def _detect_gpus() -> list[str]:
        gpus: list[str] = []
        for cmd in (["amd-smi", "list"], ["nvidia-smi", "--query-gpu=name", "--format=csv,noheader"]):
            if shutil.which(cmd[0]):
                try:
                    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
                    if proc.returncode == 0 and proc.stdout.strip():
                        gpus.extend([ln.strip() for ln in proc.stdout.splitlines() if ln.strip()][:8])
                except Exception:
                    pass
        return gpus

    @staticmethod
    def _detect_wifi_monitor() -> bool:
        if not shutil.which("iw"):
            return False
        try:
            proc = subprocess.run(["iw", "list"], capture_output=True, text=True, timeout=5, check=False)
            return "* monitor" in proc.stdout
        except Exception:
            return False

    @staticmethod
    def _check_docker() -> tuple[bool, bool]:
        if not shutil.which("docker"):
            return False, False
        try:
            info = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=6, check=False)
            if info.returncode != 0:
                return False, False
            img = subprocess.run(
                ["docker", "image", "inspect", "cybersec-kali"],
                capture_output=True,
                text=True,
                timeout=6,
                check=False,
            )
            return True, img.returncode == 0
        except Exception:
            return False, False

    @staticmethod
    def _probe_llm_endpoints(extra_endpoints: list[str] | None = None) -> list[dict[str, Any]]:
        endpoints = list(DEFAULT_LLM_ENDPOINTS)
        for idx, url in enumerate(extra_endpoints or []):
            endpoints.insert(idx, ("custom", url.rstrip("/")))
        detected: list[dict[str, Any]] = []
        seen: set[str] = set()
        for label, base_url in endpoints:
            if base_url in seen:
                continue
            seen.add(base_url)
            try:
                resp = httpx.get(f"{base_url}/models", timeout=2.0)
                if resp.status_code == 200:
                    payload = resp.json()
                    raw_models = payload.get("data", [])
                    models = [str(m.get("id", "")) for m in raw_models if m.get("id")]
                    model_details = [
                        {
                            "id": str(m.get("id", "")),
                            "description": str(m.get("description", "")),
                        }
                        for m in raw_models
                        if m.get("id")
                    ]
                    detected.append(
                        {
                            "provider": label,
                            "base_url": base_url,
                            "models": models,
                            "model_details": model_details,
                            "reachable": True,
                        }
                    )
            except Exception:
                continue
        return detected

    @staticmethod
    def _probe_kali_binaries(binaries: Sequence[str], *, refresh: bool = False) -> dict[str, bool]:
        """Batch-verify which binaries exist inside the cybersec-kali Docker image."""
        key = tuple(sorted(set(binaries)))
        if not key:
            return {}
        if not refresh:
            with _PROBE_CACHE_LOCK:
                cached = _KALI_BINS_CACHE.get(key)
                if cached is not None:
                    return dict(cached)
        if not shutil.which("docker"):
            return {b: False for b in key}
        quoted = " ".join(shlex.quote(b) for b in key)
        script = (
            f'for b in {quoted}; do '
            'if command -v "$b" >/dev/null 2>&1; then echo "OK:$b"; else echo "MISS:$b"; fi; '
            'done'
        )
        try:
            proc = subprocess.run(
                ["docker", "run", "--rm", "--entrypoint", "sh", "cybersec-kali", "-c", script],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
                stdin=subprocess.DEVNULL,
            )
            if proc.returncode != 0:
                return {b: False for b in key}
            result = {b: False for b in key}
            for line in proc.stdout.splitlines():
                line = line.strip()
                if line.startswith("OK:"):
                    result[line[3:]] = True
                elif line.startswith("MISS:"):
                    result[line[5:]] = False
            with _PROBE_CACHE_LOCK:
                _KALI_BINS_CACHE[key] = dict(result)
            return result
        except Exception:
            return {b: False for b in key}

    def _probe_binary_path(
        self,
        path: Path,
        probe_args: tuple[str, ...],
        *,
        refresh: bool = False,
    ) -> ToolHealthResult:
        if not path.is_file():
            return ToolHealthResult(
                status=TOOL_STATE_BROKEN,
                location=str(path),
                error=f"Expected executable file at {path}, but found a non-file entry",
            )
        if not os.access(path, os.X_OK):
            return ToolHealthResult(
                status=TOOL_STATE_BROKEN,
                location=str(path),
                error=f"Binary exists at {path} but is not executable (missing +x permission)",
            )
        ok, cmd_str, out_line, err = probe_executable([str(path)], probe_flags=probe_args, refresh=refresh)
        if ok:
            return ToolHealthResult(
                status=TOOL_STATE_READY,
                location=str(path),
                probe_command=cmd_str,
                probe_output=out_line,
            )
        return ToolHealthResult(
            status=TOOL_STATE_BROKEN,
            location=str(path),
            probe_command=cmd_str,
            probe_output=out_line,
            error=err or f"Executable health probe failed for {path}",
        )

    def _resolve_git_python(self, repo_dir: Path, spec_name: str) -> str:
        candidates = (
            repo_dir / ".venv" / "bin" / "python",
            repo_dir / ".venv" / "bin" / "python3",
            self.tools_root / "venvs" / spec_name.lower() / "bin" / "python",
            self.tools_root / "venvs" / spec_name.lower() / "bin" / "python3",
        )
        for cand in candidates:
            if cand.is_file() and os.access(cand, os.X_OK):
                return str(cand)
        return shutil.which("python3") or sys.executable

    def check_tool_health(
        self,
        spec: ToolSpec,
        kali_present: bool,
        *,
        kali_bins: dict[str, bool] | None = None,
        refresh: bool = False,
    ) -> ToolHealthResult:
        """Actively verify a Section 7 tool and classify it as READY, BROKEN, or MISSING."""
        binary_candidates = (spec.binary, *spec.binary_aliases)

        if spec.install_kind in ("go", "binary"):
            for bname in binary_candidates:
                p = self.tools_root / "bin" / bname
                if p.exists() or p.is_symlink():
                    if not p.exists():
                        return ToolHealthResult(
                            status=TOOL_STATE_BROKEN,
                            location=str(p),
                            error=f"Broken symlink at {p}",
                        )
                    return self._probe_binary_path(p, spec.probe_args, refresh=refresh)

        elif spec.install_kind == "venv":
            venv_dir = self.tools_root / "venvs" / spec.name.lower()
            bin_dir = venv_dir / "bin"
            for bname in binary_candidates:
                p = bin_dir / bname
                if p.exists() or p.is_symlink():
                    if not p.exists():
                        return ToolHealthResult(
                            status=TOOL_STATE_BROKEN,
                            location=str(p),
                            error=f"Broken symlink in virtualenv at {p}",
                        )
                    return self._probe_binary_path(p, spec.probe_args, refresh=refresh)
            if venv_dir.exists():
                return ToolHealthResult(
                    status=TOOL_STATE_BROKEN,
                    location=str(venv_dir),
                    error=(
                        f"Virtualenv exists at {venv_dir} but target binary "
                        f"'{spec.binary}' is missing from {bin_dir}"
                    ),
                )

        elif spec.install_kind == "git":
            repo_candidates = [self.tools_root / "src" / spec.name]
            repo_candidates.extend(self.tools_root / "src" / alias for alias in spec.src_dir_aliases)
            repo_dir = next((d for d in repo_candidates if d.exists()), None)
            if repo_dir is not None:
                entry_rel = spec.src_entry or spec.binary
                entry_path = repo_dir / entry_rel
                if not entry_path.exists():
                    return ToolHealthResult(
                        status=TOOL_STATE_BROKEN,
                        location=str(repo_dir),
                        error=(
                            f"Source directory exists at {repo_dir} but entrypoint "
                            f"'{entry_rel}' is missing (build/install incomplete)"
                        ),
                    )
                if entry_path.suffix == ".py":
                    py_bin = self._resolve_git_python(repo_dir, spec.name)
                    ok, cmd_str, out_line, err = probe_executable(
                        [py_bin, str(entry_path)],
                        probe_flags=spec.probe_args,
                        refresh=refresh,
                    )
                    if ok:
                        return ToolHealthResult(
                            status=TOOL_STATE_READY,
                            location=str(entry_path),
                            probe_command=cmd_str,
                            probe_output=out_line,
                        )
                    return ToolHealthResult(
                        status=TOOL_STATE_BROKEN,
                        location=str(entry_path),
                        probe_command=cmd_str,
                        probe_output=out_line,
                        error=err or f"Python entrypoint probe failed for {entry_path}",
                    )
                return self._probe_binary_path(entry_path, spec.probe_args, refresh=refresh)

        elif spec.install_kind == "kali":
            if kali_present:
                in_image = True if kali_bins is None else bool(kali_bins.get(spec.binary, False))
                if in_image:
                    return ToolHealthResult(
                        status=TOOL_STATE_READY,
                        location=f"docker:cybersec-kali/{spec.binary}",
                        probe_command=f"docker run --rm --entrypoint sh cybersec-kali -c 'command -v {spec.binary}'",
                        probe_output=f"present in cybersec-kali ({spec.binary})",
                    )
                return ToolHealthResult(
                    status=TOOL_STATE_BROKEN,
                    location=f"docker:cybersec-kali/{spec.binary}",
                    error=f"Docker image cybersec-kali is present, but '{spec.binary}' was not found inside it",
                )

        # Fallback: check system PATH (excluding hardcoded ~/.tools/bin so custom tools_root stays isolated)
        sys_path = os.environ.get("PATH", "")
        for bname in binary_candidates:
            found = shutil.which(bname, path=sys_path)
            if found:
                return self._probe_binary_path(Path(found), spec.probe_args, refresh=refresh)

        return ToolHealthResult(status=TOOL_STATE_MISSING)

    def _check_tool_installed(self, spec: ToolSpec, kali_present: bool) -> tuple[bool, str]:
        """Backward-compatible wrapper returning (is_ready, location)."""
        res = self.check_tool_health(spec, kali_present)
        return res.installed, res.location

    @staticmethod
    def calibrate_config_for_host(ram_total_gb: float, detected_llms: list[dict[str, Any]]) -> dict[str, Any]:
        """Compute safe RAM watermarks, Docker caps, and default LLM routing for this host."""
        if ram_total_gb >= 48.0:
            rg = {"green_min_available_gb": 12.0, "yellow_min_available_gb": 8.0, "orange_min_available_gb": 5.0, "green_max_concurrency": 2}
            docker_mem = "4g"
            heavy_mem = "6g"
        elif ram_total_gb >= 24.0:
            rg = {"green_min_available_gb": 6.0, "yellow_min_available_gb": 4.0, "orange_min_available_gb": 2.5, "green_max_concurrency": 1}
            docker_mem = "3g"
            heavy_mem = "4g"
        else:
            rg = {"green_min_available_gb": 3.5, "yellow_min_available_gb": 2.0, "orange_min_available_gb": 1.2, "green_max_concurrency": 1}
            docker_mem = "2g"
            heavy_mem = "2g"

        base_url = "http://127.0.0.1:8080/v1"
        primary_model = "deepseek-v4.1-flash-tp4"
        utility_model = primary_model
        if detected_llms:
            base_url = detected_llms[0]["base_url"]
            models = detected_llms[0]["models"]
            details_by_id = {
                d["id"]: d.get("description", "").lower()
                for d in (detected_llms[0].get("model_details") or [])
            }
            if models:
                # Prefer the configured DeepSeek V4.1 Flash TP4 route when present, then any
                # DeepSeek route; otherwise fall back to the first discovered model.
                if "deepseek-v4.1-flash-tp4" in models:
                    primary_model = "deepseek-v4.1-flash-tp4"
                else:
                    deepseek = [m for m in models if "deepseek" in m.lower()]
                    primary_model = deepseek[0] if deepseek else models[0]

                # CRITICAL: Never pick an exclusive model ("unloads everything else") as utility_model,
                # because alternating with primary_model causes 30 GB RAM model-swap thrashing!
                def _is_exclusive(mid: str) -> bool:
                    desc = details_by_id.get(mid, "")
                    return "unloads everything else" in desc or "unloads all" in desc

                # DeepSeek V4.1 Flash TP4 is exclusive: it unloads every other route on load.
                # Keep all roles on the same primary route unless a non-exclusive co-grouped
                # utility pool of that exact family exists; otherwise alternating models
                # causes RAM model-swap thrashing.
                co_grouped = [
                    m
                    for m in models
                    if m != primary_model
                    and not _is_exclusive(m)
                    and ("pool" in m.lower() or "group" in details_by_id.get(m, ""))
                    and "deepseek" in m.lower()
                ]
                if co_grouped and ram_total_gb >= 48.0 and "unloads everything else" not in details_by_id.get(primary_model, ""):
                    utility_model = co_grouped[0]
                else:
                    # Safe default: single-model mode on primary_model (zero eviction thrashing)
                    utility_model = primary_model

        return {
            "llm": {
                "base_url": base_url,
                "primary_model": primary_model,
                "utility_model": utility_model,
            },
            "resource_guard": rg,
            "runner": {
                "docker_mem_limit": docker_mem,
                "heavy_docker_mem_limit": heavy_mem,
            },
        }

    def diagnose(
        self,
        extra_llm_endpoints: list[str] | None = None,
        *,
        refresh: bool = False,
    ) -> HostDiagnosis:
        vm = psutil.virtual_memory()
        gib = 1024.0 ** 3
        ram_total = vm.total / gib
        ram_avail = vm.available / gib
        try:
            disk_free = shutil.disk_usage(self.tools_root if self.tools_root.exists() else Path.cwd()).free / gib
        except OSError:
            disk_free = 0.0

        prereq_bins = [
            ("python3", "--version"),
            ("git", "--version"),
            ("go", "version"),
            ("uv", "--version"),
            ("pip3", "--version"),
            ("docker", "--version"),
            ("curl", "--version"),
            ("unzip", "-v"),
        ]
        prereqs: dict[str, dict[str, Any]] = {}
        for b, flag in prereq_bins:
            ok, ver = self._cmd_version(b, flag)
            prereqs[b] = {"installed": ok, "version": ver}

        docker_ready, kali_present = self._check_docker()
        detected_llms = self._probe_llm_endpoints(extra_llm_endpoints)

        kali_bins: dict[str, bool] | None = None
        if kali_present:
            kali_specs = [s.binary for s in SECTION_7_TOOLS if s.install_kind == "kali"]
            kali_bins = self._probe_kali_binaries(kali_specs, refresh=refresh)

        tools_status: list[dict[str, Any]] = []
        installed_n = 0
        broken_n = 0
        missing_n = 0
        for spec in SECTION_7_TOOLS:
            health = self.check_tool_health(
                spec,
                kali_present,
                kali_bins=kali_bins,
                refresh=refresh,
            )
            if health.status == TOOL_STATE_READY:
                installed_n += 1
            elif health.status == TOOL_STATE_BROKEN:
                broken_n += 1
            else:
                missing_n += 1
            tools_status.append(
                {
                    "name": spec.name,
                    "layer": spec.layer,
                    "install_kind": spec.install_kind,
                    "binary": spec.binary,
                    "install_source": spec.install_source,
                    "optional": spec.optional,
                    "status": health.status,
                    "installed": health.installed,
                    "location": health.location,
                    "probe_command": health.probe_command,
                    "probe_output": health.probe_output,
                    "error": health.error,
                }
            )

        rec_cfg = self.calibrate_config_for_host(ram_total, detected_llms)

        return HostDiagnosis(
            diagnosed_at=utc_now_iso(),
            os_name=platform.system(),
            os_release=platform.release(),
            architecture=platform.machine(),
            cpu_count=os.cpu_count() or 1,
            ram_total_gb=ram_total,
            ram_available_gb=ram_avail,
            disk_free_gb=disk_free,
            gpus=self._detect_gpus(),
            wifi_monitor_capable=self._detect_wifi_monitor(),
            prereqs=prereqs,
            docker_daemon_ready=docker_ready,
            kali_image_present=kali_present,
            detected_llm_endpoints=detected_llms,
            tools=tools_status,
            installed_count=installed_n,
            broken_count=broken_n,
            missing_count=missing_n,
            recommended_config=rec_cfg,
        )
