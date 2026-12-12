"""Host-wide security tool discovery.

The harness must always use every relevant tool and method accessible on the host — not
only the curated Section 7 list. `discover_installed_security_tools()` scans `~/.tools/bin`,
`~/.tools/venvs/*/bin`, `~/.tools/src`, and PATH for known offensive/defensive security
binaries; `register_discovered_tools()` registers any not already in the AdapterRegistry as
GenericCliAdapters so both the OperatorChatAgent catalog and the mission Planner see them.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from harness.adapters.base import GenericCliAdapter
from harness.models import RiskLevel

# name -> metadata for every security binary the harness knows how to drive generically.
# Tools with first-class adapters are skipped automatically during registration.
KNOWN_SECURITY_TOOLS: dict[str, dict[str, Any]] = {
    # --- Web recon / fuzzing / exploitation ---
    "subfinder": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "httpx": {"layer": "web_recon", "risk": RiskLevel.LOW},
    "katana": {"layer": "web_recon", "risk": RiskLevel.LOW},
    "amass": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "assetfinder": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "waybackurls": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "gau": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "whatweb": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "wafw00f": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "ffuf": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "gobuster": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "wfuzz": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "dirb": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "dirsearch": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "nikto": {"layer": "web_fuzz", "risk": RiskLevel.LOW},
    "arjun": {"layer": "web_recon", "risk": RiskLevel.LOW},
    "paramspider": {"layer": "web_recon", "risk": RiskLevel.PASSIVE},
    "nuclei": {"layer": "web_cve", "risk": RiskLevel.LOW},
    "sqlmap": {"layer": "web_sqli", "risk": RiskLevel.INTRUSIVE},
    "commix": {"layer": "web_exploit", "risk": RiskLevel.INTRUSIVE},
    "dalfox": {"layer": "web_exploit", "risk": RiskLevel.INTRUSIVE},
    "schemathesis": {"layer": "web_api", "risk": RiskLevel.INTRUSIVE},
    "jwt_tool.py": {"layer": "web_auth", "risk": RiskLevel.INTRUSIVE, "name_override": "jwt_tool"},
    "jwt": {"layer": "web_auth", "risk": RiskLevel.INTRUSIVE, "name_override": "jwt_tool"},
    "mitmdump": {"layer": "http_proxy", "risk": RiskLevel.LOW, "name_override": "mitmproxy"},
    "mitmproxy": {"layer": "http_proxy", "risk": RiskLevel.LOW, "name_override": "mitmproxy"},
    # --- Network / LAN ---
    "nmap": {"layer": "network", "risk": RiskLevel.LOW},
    "masscan": {"layer": "network", "risk": RiskLevel.LOW},
    "rustscan": {"layer": "network", "risk": RiskLevel.LOW},
    "arp-scan": {"layer": "network", "risk": RiskLevel.LOW},
    "nbtscan": {"layer": "network", "risk": RiskLevel.LOW},
    "avahi-browse": {"layer": "network", "risk": RiskLevel.PASSIVE},
    "responder": {"layer": "lan_attack", "risk": RiskLevel.INTRUSIVE, "requires_kali": True},
    "bettercap": {"layer": "lan_attack", "risk": RiskLevel.INTRUSIVE, "requires_kali": True},
    "netdiscover": {"layer": "network", "risk": RiskLevel.LOW},
    "netexec": {"layer": "lan_shares", "risk": RiskLevel.INTRUSIVE},
    "nxc": {"layer": "lan_shares", "risk": RiskLevel.INTRUSIVE, "name_override": "netexec"},
    "crackmapexec": {"layer": "lan_shares", "risk": RiskLevel.INTRUSIVE, "name_override": "netexec"},
    "smbmap": {"layer": "lan_shares", "risk": RiskLevel.LOW},
    "enum4linux-ng": {"layer": "lan_shares", "risk": RiskLevel.INTRUSIVE},
    "rpcclient": {"layer": "lan_shares", "risk": RiskLevel.LOW},
    "smbclient": {"layer": "lan_shares", "risk": RiskLevel.LOW, "name_override": "impacket-smbclient"},
    "getsecrets": {"layer": "lan_attack", "risk": RiskLevel.INTRUSIVE, "name_override": "impacket-getsecrets"},
    "secretsdump": {"layer": "lan_attack", "risk": RiskLevel.INTRUSIVE, "name_override": "impacket-secretsdump"},
    "psexec": {"layer": "lan_attack", "risk": RiskLevel.INTRUSIVE, "name_override": "impacket-psexec"},
    # --- Credential attack / passwords ---
    "hydra": {"layer": "cred_bruteforce", "risk": RiskLevel.INTRUSIVE},
    "medusa": {"layer": "cred_bruteforce", "risk": RiskLevel.INTRUSIVE},
    "hashcat": {"layer": "passwords", "risk": RiskLevel.PASSIVE},
    "john": {"layer": "passwords", "risk": RiskLevel.PASSIVE},
    # --- Device management / IoT / hardware ---
    "ipmitool": {"layer": "device_mgmt", "risk": RiskLevel.INTRUSIVE},
    "onesixtyone": {"layer": "snmp", "risk": RiskLevel.LOW},
    "snmpwalk": {"layer": "snmp", "risk": RiskLevel.LOW},
    "snmpcheck": {"layer": "snmp", "risk": RiskLevel.LOW},
    "adb": {"layer": "mobile_device", "risk": RiskLevel.INTRUSIVE},
    "scrcpy": {"layer": "mobile_device", "risk": RiskLevel.LOW},
    "bluetoothctl": {"layer": "bluetooth", "risk": RiskLevel.INTRUSIVE},
    "hcitool": {"layer": "bluetooth", "risk": RiskLevel.LOW},
    "spooftooph": {"layer": "bluetooth", "risk": RiskLevel.INTRUSIVE, "requires_kali": True},
    "rfcomm": {"layer": "bluetooth", "risk": RiskLevel.LOW},
    "lsusb": {"layer": "usb_device", "risk": RiskLevel.PASSIVE, "local_only": True},
    "udevadm": {"layer": "usb_device", "risk": RiskLevel.PASSIVE, "local_only": True},
    "socat": {"layer": "serial_device", "risk": RiskLevel.LOW},
    "mosquitto_sub": {"layer": "iot_mqtt", "risk": RiskLevel.LOW},
    "mosquitto_pub": {"layer": "iot_mqtt", "risk": RiskLevel.INTRUSIVE},
    "curl": {"layer": "generic_http", "risk": RiskLevel.LOW},
    # --- WiFi ---
    "wifite": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE, "name_override": "wifite2"},
    "aircrack-ng": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE},
    "hcxdumptool": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE},
    "reaver": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE},
    "bully": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE},
    "pskracker": {"layer": "wifi", "risk": RiskLevel.INTRUSIVE},
    # --- Host / code / firmware ---
    "semgrep": {"layer": "sast", "risk": RiskLevel.PASSIVE, "local_only": True},
    "gitleaks": {"layer": "secrets", "risk": RiskLevel.PASSIVE, "local_only": True},
    "trivy": {"layer": "host_cve", "risk": RiskLevel.PASSIVE, "local_only": True},
    "lynis": {"layer": "host_cve", "risk": RiskLevel.PASSIVE, "local_only": True},
    "binwalk": {"layer": "firmware", "risk": RiskLevel.PASSIVE, "local_only": True},
    "emba": {"layer": "firmware", "risk": RiskLevel.PASSIVE, "local_only": True, "is_heavy": True},
    "cve-bin-tool": {"layer": "host_cve", "risk": RiskLevel.PASSIVE, "local_only": True},
    "yara": {"layer": "secrets", "risk": RiskLevel.PASSIVE, "local_only": True},
    # --- OSINT / account takeover ---
    "sherlock": {"layer": "account_takeover", "risk": RiskLevel.PASSIVE},
    "theHarvester": {"layer": "account_takeover", "risk": RiskLevel.PASSIVE},
}


def _augmented_search_dirs(tools_root: Path) -> list[Path]:
    home = Path.home()
    dirs = [
        tools_root / "bin",
        *(p.parent for p in (tools_root / "venvs").glob("*/bin/*") if p.is_file()),
        home / ".local/bin",
        home / ".local/go/bin",
    ]
    dirs.extend(Path(p) for p in os.environ.get("PATH", "").split(os.pathsep) if p)
    return dirs


def discover_installed_security_tools(tools_root: Path | str = "~/.tools") -> dict[str, str]:
    """Return {canonical_tool_name: binary_path} for every known security binary found on the host."""
    root = Path(tools_root).expanduser()
    dirs = _augmented_search_dirs(root)
    found: dict[str, str] = {}
    for binary, meta in KNOWN_SECURITY_TOOLS.items():
        canonical = str(meta.get("name_override", binary))
        if canonical in found:
            continue
        for d in dirs:
            candidate = d / binary
            try:
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    found[canonical] = str(candidate)
                    break
            except OSError:
                continue
        else:
            resolved = shutil.which(binary)
            if resolved:
                found[canonical] = resolved
    return found


def register_discovered_tools(registry: Any, tools_root: Path | str = "~/.tools") -> list[str]:
    """Register discovered security tools missing from the registry as GenericCliAdapters.

    Returns the list of newly registered canonical tool names.
    """
    registered_now: list[str] = []
    known_registered = {n.lower() for n in registry.list_tools()}
    for canonical in discover_installed_security_tools(tools_root):
        if canonical.lower() in known_registered:
            continue
        meta = next(
            (m for b, m in KNOWN_SECURITY_TOOLS.items() if str(m.get("name_override", b)) == canonical),
            {"layer": "general", "risk": RiskLevel.LOW},
        )
        registry.register(
            GenericCliAdapter(
                canonical,
                layer=str(meta.get("layer", "general")),
                default_risk=meta.get("risk", RiskLevel.LOW),
                is_heavy=bool(meta.get("is_heavy", False)),
                requires_kali=bool(meta.get("requires_kali", False)),
                aliases=tuple(meta.get("aliases", ())),
            )
        )
        registered_now.append(canonical)
    return registered_now
