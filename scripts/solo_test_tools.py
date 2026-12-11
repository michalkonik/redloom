#!/usr/bin/env python3
"""Solo-test every installed Section 7 tool and log results to ~/.tools/versions.txt.

Run after scripts/provision_tools.sh (and optionally with docker/lab up):
    python3 scripts/solo_test_tools.py --out ~/.tools/versions.txt
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")


TOOLS_MATRIX: list[tuple[str, list[str], str]] = [
    ("subfinder", ["subfinder", "-version"], "native"),
    ("httpx", ["httpx", "-version"], "native"),
    ("katana", ["katana", "-version"], "native"),
    ("nuclei", ["nuclei", "-version"], "native"),
    ("ffuf", ["ffuf", "-V"], "native"),
    ("dalfox", ["dalfox", "version"], "native"),
    ("gitleaks", ["gitleaks", "version"], "native"),
    ("trivy", ["trivy", "--version"], "native"),
    ("sqlmap", ["sqlmap", "--version"], "venv"),
    ("arjun", ["arjun", "--help"], "venv"),
    ("wafw00f", ["wafw00f", "--version"], "venv"),
    ("commix", ["commix", "--version"], "venv"),
    ("schemathesis", ["schemathesis", "--version"], "venv"),
    ("mitmproxy", ["mitmdump", "--version"], "venv"),
    ("semgrep", ["semgrep", "--version"], "venv"),
    ("netexec", ["nxc", "--version"], "venv"),
    ("sherlock", ["sherlock", "--version"], "venv"),
    ("theHarvester", ["theHarvester", "-h"], "venv"),
    ("strix", ["strix", "--help"], "venv"),
    ("nmap", ["kali-run", "nmap", "--version"], "kali"),
    ("testssl.sh", ["kali-run", "testssl", "--version"], "kali"),
    ("smbmap", ["kali-run", "smbmap", "-h"], "kali"),
    ("hashcat", ["kali-run", "hashcat", "--version"], "kali"),
    ("hcxdumptool", ["kali-run", "hcxdumptool", "--version"], "kali"),
    ("wifite", ["kali-run", "wifite", "--help"], "kali"),
    ("binwalk", ["kali-run", "binwalk", "--help"], "kali"),
    ("lynis", ["kali-run", "lynis", "--version"], "kali"),
    ("psql", ["kali-run", "psql", "--version"], "kali"),
    ("redis-cli", ["kali-run", "redis-cli", "--version"], "kali"),
    ("sqlite3", ["kali-run", "sqlite3", "--version"], "kali"),
]


def resolve_cmd(tools_root: Path, tool_name: str, cmd: list[str], kind: str) -> list[str] | None:
    exe = cmd[0]
    if kind == "venv":
        venv_bin = tools_root / "venvs" / tool_name.lower() / "bin" / exe
        if venv_bin.exists():
            return [str(venv_bin), *cmd[1:]]
    local_bin = tools_root / "bin" / exe
    if local_bin.exists():
        return [str(local_bin), *cmd[1:]]
    found = shutil.which(exe)
    if found:
        return [found, *cmd[1:]]
    return None


def solo_test_all(tools_root: Path, out_path: Path) -> tuple[int, int]:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"=== bounties-hunter solo-test log {datetime.now(timezone.utc).isoformat()} ==="]
    passed = 0
    missing_or_failed = 0

    for name, cmd, kind in TOOLS_MATRIX:
        resolved = resolve_cmd(tools_root, name, cmd, kind)
        if not resolved:
            lines.append(f"[MISSING] {name:<18} ({kind})")
            missing_or_failed += 1
            continue
        try:
            proc = subprocess.run(
                resolved,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            clean_out = ANSI_RE.sub("", (proc.stdout or proc.stderr)).strip()
            first_line = (clean_out.splitlines() or ["ok"])[0][:100]
            if proc.returncode in (0, 1, 2):
                lines.append(f"[PASS]    {name:<18} ({kind}) -> {first_line}")
                passed += 1
            else:
                lines.append(f"[FAIL]    {name:<18} ({kind}) rc={proc.returncode} -> {first_line}")
                missing_or_failed += 1
        except Exception as exc:
            lines.append(f"[ERROR]   {name:<18} ({kind}) -> {exc}")
            missing_or_failed += 1

    lines.append(f"=== summary: {passed} passed, {missing_or_failed} missing/failed ===")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return passed, missing_or_failed


def main() -> int:
    parser = argparse.ArgumentParser(description="Solo-test installed security assessment tools.")
    parser.add_argument("--tools-root", default=os.path.expanduser("~/.tools"))
    parser.add_argument("--out", default=os.path.expanduser("~/.tools/versions.txt"))
    parser.add_argument("--strict", action="store_true", help="Exit non-zero if any optional tool is missing")
    args = parser.parse_args()
    passed, failed = solo_test_all(Path(args.tools_root), Path(args.out))
    if args.strict:
        return 0 if passed > 0 and failed == 0 else 1
    return 0 if passed >= 15 else 1


if __name__ == "__main__":
    sys.exit(main())
