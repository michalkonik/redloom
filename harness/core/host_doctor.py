"""Host machine diagnostic probe for new-machine onboarding and capability auditing.

Detects OS, CPU, RAM, disk headroom, GPUs, wireless interfaces, local LLM endpoints,
container runtime, developer toolchains, and every Section 7 security assessment tool.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import psutil

from harness.models import utc_now_iso


@dataclass
class ToolSpec:
    name: str
    layer: str
    install_kind: str  # go | venv | git | binary | kali
    binary: str
    install_source: str
    optional: bool = False


SECTION_7_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec("subfinder", "web_recon", "go", "subfinder", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"),
    ToolSpec("httpx", "web_recon", "go", "httpx", "github.com/projectdiscovery/httpx/cmd/httpx@latest"),
    ToolSpec("katana", "web_recon", "go", "katana", "github.com/projectdiscovery/katana/cmd/katana@latest"),
    ToolSpec("nuclei", "web_cve", "go", "nuclei", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"),
    ToolSpec("ffuf", "web_recon", "go", "ffuf", "github.com/ffuf/ffuf/v2@latest"),
    ToolSpec("dalfox", "web_exploit", "go", "dalfox", "github.com/hahwul/dalfox/v2@latest"),
    ToolSpec("gitleaks", "secrets", "go", "gitleaks", "github.com/gitleaks/gitleaks/v8@latest"),
    ToolSpec("trivy", "host_cve", "binary", "trivy", "https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh"),
    ToolSpec("sqlmap", "web_sqli", "venv", "sqlmap", "sqlmap"),
    ToolSpec("arjun", "web_recon", "venv", "arjun", "arjun"),
    ToolSpec("wafw00f", "web_recon", "venv", "wafw00f", "wafw00f"),
    ToolSpec("commix", "web_exploit", "venv", "commix", "commix"),
    ToolSpec("schemathesis", "web_api", "venv", "schemathesis", "schemathesis"),
    ToolSpec("mitmproxy", "http_proxy", "venv", "mitmdump", "mitmproxy"),
    ToolSpec("semgrep", "sast", "venv", "semgrep", "semgrep"),
    ToolSpec("impacket", "host_posture", "venv", "impacket-smbclient", "impacket"),
    ToolSpec("sherlock", "account_takeover", "venv", "sherlock", "sherlock-project"),
    ToolSpec("theharvester", "account_takeover", "venv", "theHarvester", "theHarvester @ git+https://github.com/laramies/theHarvester"),
    ToolSpec("netexec", "lan_shares", "venv", "nxc", "netexec @ git+https://github.com/Pennyw0rth/NetExec"),
    ToolSpec("strix", "sub_harness", "venv", "strix", "strix @ git+https://github.com/usestrix/strix"),
    ToolSpec("vulnhuntr", "sast", "venv", "vulnhuntr", "vulnhuntr @ git+https://github.com/protectai/vulnhuntr"),
    ToolSpec("jwt_tool", "http_proxy", "git", "jwt_tool.py", "https://github.com/ticarpi/jwt_tool.git"),
    ToolSpec("testssl.sh", "tls", "git", "testssl.sh", "https://github.com/drwetter/testssl.sh.git"),
    ToolSpec("routersploit", "router", "git", "rsf.py", "https://github.com/threat9/routersploit.git"),
    ToolSpec("stride-gpt", "threat_model", "git", "main.py", "https://github.com/mrwadams/stride-gpt.git"),
    ToolSpec("shannon", "sub_harness", "git", "README.md", "https://github.com/KeygraphHQ/shannon.git"),
    ToolSpec("hexstrike-ai", "mcp", "git", "README.md", "https://github.com/0x4m4/hexstrike-ai.git"),
    ToolSpec("pskracker", "wifi", "git", "README.md", "https://github.com/soxrok2212/PSKracker.git", optional=True),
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

    def _check_tool_installed(self, spec: ToolSpec, kali_present: bool) -> tuple[bool, str]:
        if spec.install_kind == "go" or spec.install_kind == "binary":
            p = self.tools_root / "bin" / spec.binary
            if p.exists() and os.access(p, os.X_OK):
                return True, str(p)
        elif spec.install_kind == "venv":
            p = self.tools_root / "venvs" / spec.name.lower() / "bin" / spec.binary
            if p.exists():
                return True, str(p)
        elif spec.install_kind == "git":
            p = self.tools_root / "src" / spec.name
            if p.exists():
                return True, str(p)
        elif spec.install_kind == "kali":
            if kali_present:
                return True, f"docker:cybersec-kali/{spec.binary}"

        found = shutil.which(spec.binary)
        if found:
            return True, found
        return False, ""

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
        primary_model = "qwen3.8-flash-next-uncensored"
        utility_model = "gemma-4-26b-a4b-pool"
        if detected_llms:
            base_url = detected_llms[0]["base_url"]
            models = detected_llms[0]["models"]
            details_by_id = {
                d["id"]: d.get("description", "").lower()
                for d in (detected_llms[0].get("model_details") or [])
            }
            if models:
                # Prefer uncensored / flagship model if present, else first discovered model
                uncensored = [m for m in models if "uncensored" in m.lower() or "qwen3.8" in m.lower()]
                primary_model = uncensored[0] if uncensored else models[0]

                # CRITICAL: Never pick an exclusive model ("unloads everything else") as utility_model,
                # because alternating with primary_model causes 30 GB RAM model-swap thrashing!
                def _is_exclusive(mid: str) -> bool:
                    desc = details_by_id.get(mid, "")
                    return "unloads everything else" in desc or "unloads all" in desc

                co_grouped = [
                    m
                    for m in models
                    if m != primary_model
                    and not _is_exclusive(m)
                    and ("pool" in m.lower() or "group" in details_by_id.get(m, ""))
                    and "gemma" in m.lower()
                ]
                if co_grouped and ram_total_gb >= 48.0:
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

    def diagnose(self, extra_llm_endpoints: list[str] | None = None) -> HostDiagnosis:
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

        tools_status: list[dict[str, Any]] = []
        installed_n = 0
        missing_n = 0
        for spec in SECTION_7_TOOLS:
            ok, loc = self._check_tool_installed(spec, kali_present)
            if ok:
                installed_n += 1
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
                    "installed": ok,
                    "location": loc,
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
            missing_count=missing_n,
            recommended_config=rec_cfg,
        )
