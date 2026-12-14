"""Managed mitmproxy capture daemon & Session Vault broker (TASK-09).

Launches `~/.tools/venvs/mitmproxy/bin/mitmdump` strictly on an ephemeral `127.0.0.1`
port per mission, filters traffic through the mission's ScopeGuard allowlist, stores
redacted HTTP/HTTPS/GraphQL/WebSocket exchanges in `mission.db` (`captured_traffic`),
and persists sensitive cookies/tokens in a `0600` Session Vault (`<mission_dir>/sessions.json`).

Lifecycle:
- `start()`  writes `0600` scope policy, spawns detached `mitmdump` on `127.0.0.1:<port>`,
             waits until the TCP listener is ready, persists `proxy_state.json`, and
             registers `atexit` cleanup.
- `status()` reports PID liveness, listen URL, captured traffic count, and vault refs
             (never raw secrets).
- `stop()`   terminates the process group cleanly (`SIGTERM` -> `SIGKILL`), updates
             state, and is safe/idempotent on repeated calls.
- Context manager (`with ProxyCaptureDaemon(...) as proxy:`) guarantees cleanup on exit.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from harness.core.memory import MissionStore
from harness.models import Allowlist, utc_now_iso
from harness.policy.scope_guard import PROTECTED_THIRD_PARTY_DOMAINS
from harness.tools.mitm_capture_addon import DEFAULT_MAX_BODY_CHARS, _atomic_write_0600

DEFAULT_MITMDUMP_BIN = "~/.tools/venvs/mitmproxy/bin/mitmdump"
ADDON_SCRIPT = Path(__file__).resolve().parent / "mitm_capture_addon.py"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def resolve_mitmdump_binary(explicit: str | Path | None = None) -> Path | None:
    """Locate a runnable mitmdump binary on this host."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_bin = os.environ.get("BH_MITMDUMP_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    candidates.append(Path(DEFAULT_MITMDUMP_BIN).expanduser())
    found = shutil.which("mitmdump")
    if found:
        candidates.append(Path(found))
    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return cand
    return None


def _pick_ephemeral_port(host: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _tcp_listening(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError):
        return os.path.exists(f"/proc/{pid}")


def build_scope_policy(
    allowlist: Allowlist,
    *,
    excluded_paths: list[str] | None = None,
) -> dict[str, Any]:
    """Serialize a harness Allowlist + protected domains for the mitmproxy addon."""
    raw_excluded_paths = list(getattr(allowlist, "excluded_paths", None) or [])
    if excluded_paths:
        raw_excluded_paths.extend(excluded_paths)
    return {
        "hosts": list(allowlist.hosts or []),
        "urls": list(allowlist.urls or []),
        "cidrs": list(allowlist.cidrs or []),
        "excluded_hosts": list(allowlist.excluded_hosts or []),
        "excluded_paths": raw_excluded_paths,
        "protected_domains": sorted(PROTECTED_THIRD_PARTY_DOMAINS),
    }


class ProxyCaptureDaemon:
    """Per-mission managed mitmdump capture proxy bound strictly to loopback."""

    def __init__(
        self,
        *,
        mission_id: str,
        mission_dir: str | Path,
        allowlist: Allowlist,
        mitmdump_bin: str | Path | None = None,
        host: str = "127.0.0.1",
        port: int = 0,
        default_account_label: str = "anonymous",
        max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
    ) -> None:
        if host not in LOOPBACK_HOSTS:
            raise ValueError(f"ProxyCaptureDaemon must bind strictly to loopback, got {host!r}")
        self.mission_id = mission_id
        self.mission_dir = Path(mission_dir)
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        self.allowlist = allowlist
        self.mitmdump_bin = mitmdump_bin
        self.host = "127.0.0.1" if host == "localhost" else host
        self.requested_port = int(port)
        self.port: int = int(port)
        self.default_account_label = default_account_label or "anonymous"
        self.max_body_chars = int(max_body_chars)

        self.store = MissionStore(self.mission_dir)
        self.state_path = self.mission_dir / "proxy_state.json"
        self.policy_path = self.mission_dir / "proxy_policy.json"
        self.account_file = self.mission_dir / "proxy_account.txt"
        self.vault_path = self.mission_dir / "sessions.json"
        self.log_path = self.mission_dir / "proxy_capture.log"
        self.confdir = self.mission_dir / ".mitmproxy"

        self._proc: subprocess.Popen[bytes] | None = None
        self._atexit_registered = False

    @property
    def proxy_url(self) -> str:
        return f"http://{self.host}:{self.port}" if self.port else ""

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.exists():
            return {}
        try:
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def _save_state(self, state: dict[str, Any]) -> None:
        tmp = self.state_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.state_path)

    def set_account_label(self, account_label: str) -> str:
        """Switch the active account tag (e.g. 'account_a', 'account_b', 'anonymous') live."""
        cleaned = (account_label or "anonymous").strip() or "anonymous"
        tmp = self.account_file.with_suffix(".txt.tmp")
        tmp.write_text(cleaned + "\n", encoding="utf-8")
        tmp.replace(self.account_file)
        return cleaned

    def start(self, *, timeout_s: float = 12.0) -> dict[str, Any]:
        """Start managed mitmdump on an ephemeral loopback port."""
        # Reuse if already alive for this mission
        existing = self._load_state()
        if existing.get("pid") and _pid_alive(int(existing["pid"])):
            ex_port = int(existing.get("port") or 0)
            if ex_port and _tcp_listening(self.host, ex_port):
                self.port = ex_port
                return self.status()

        binary = resolve_mitmdump_binary(self.mitmdump_bin)
        if binary is None:
            raise FileNotFoundError(
                f"mitmdump binary not found (checked {self.mitmdump_bin or DEFAULT_MITMDUMP_BIN} and PATH)"
            )

        # Ensure mission row exists so foreign keys on captured_traffic succeed
        if self.store.get_mission(self.mission_id) is None:
            first_target = (self.allowlist.urls or self.allowlist.hosts or ["http://127.0.0.1"])[0]
            self.store.create_mission(
                mission_id=self.mission_id,
                prompt="Managed mitmproxy traffic capture",
                target=str(first_target),
            )

        self.port = self.requested_port or _pick_ephemeral_port(self.host)
        self.confdir.mkdir(parents=True, exist_ok=True)
        self.set_account_label(self.default_account_label)

        policy_blob = {
            "mission_id": self.mission_id,
            "db_path": str(self.store.db_path),
            "vault_path": str(self.vault_path),
            "account_file": str(self.account_file),
            "default_account_label": self.default_account_label,
            "max_body_chars": self.max_body_chars,
            "scope_policy": build_scope_policy(self.allowlist),
        }
        _atomic_write_0600(self.policy_path, json.dumps(policy_blob, indent=2) + "\n")

        cmd = [
            str(binary),
            "--listen-host",
            self.host,
            "--listen-port",
            str(self.port),
            "--set",
            f"confdir={self.confdir}",
            "--set",
            "flow_detail=0",
            "-s",
            str(ADDON_SCRIPT),
            "--quiet",
        ]
        env = dict(os.environ)
        env["BH_PROXY_CONFIG"] = str(self.policy_path)

        log_fh = self.log_path.open("ab")
        try:
            self._proc = subprocess.Popen(
                cmd,
                stdout=log_fh,
                stderr=log_fh,
                env=env,
                start_new_session=True,
            )
        finally:
            log_fh.close()

        pid = self._proc.pid
        pgid = os.getpgid(pid)
        deadline = time.monotonic() + float(timeout_s)
        ready = False
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                break
            if _tcp_listening(self.host, self.port):
                ready = True
                break
            time.sleep(0.1)

        if not ready:
            tail = ""
            if self.log_path.exists():
                tail = self.log_path.read_text(encoding="utf-8", errors="replace")[-1000:]
            self._terminate_pid(pid, pgid)
            raise RuntimeError(
                f"mitmdump failed to bind {self.host}:{self.port} within {timeout_s}s. Log tail: {tail}"
            )

        state = {
            "mission_id": self.mission_id,
            "pid": pid,
            "pgid": pgid,
            "host": self.host,
            "port": self.port,
            "proxy_url": self.proxy_url,
            "vault_path": str(self.vault_path),
            "db_path": str(self.store.db_path),
            "ca_cert_path": str(self.confdir / "mitmproxy-ca-cert.pem"),
            "started_at": utc_now_iso(),
            "running": True,
        }
        self._save_state(state)

        if not self._atexit_registered:
            atexit.register(self.stop)
            self._atexit_registered = True

        return self.status()

    def status(self) -> dict[str, Any]:
        """Return daemon health, listen address, and capture metrics (no raw secrets)."""
        state = self._load_state()
        pid = int(state.get("pid") or 0)
        port = int(state.get("port") or self.port or 0)
        host = str(state.get("host") or self.host)
        alive = _pid_alive(pid) and (port > 0 and _tcp_listening(host, port))
        account_label = self.default_account_label
        if self.account_file.exists():
            try:
                account_label = self.account_file.read_text(encoding="utf-8").strip() or account_label
            except OSError:
                pass
        vault_mode = None
        if self.vault_path.exists():
            vault_mode = oct(self.vault_path.stat().st_mode & 0o777)
        return {
            "mission_id": self.mission_id,
            "running": alive,
            "pid": pid if alive else None,
            "host": host,
            "port": port if alive else None,
            "proxy_url": f"http://{host}:{port}" if alive else "",
            "account_label": account_label,
            "captured_count": self.store.count_captured_traffic(self.mission_id),
            "session_vault_refs": len(self.store.list_session_vault_refs(self.mission_id)),
            "vault_exists": self.vault_path.exists(),
            "vault_mode": vault_mode,
            "ca_cert_path": str(self.confdir / "mitmproxy-ca-cert.pem"),
        }

    def _terminate_pid(self, pid: int, pgid: int) -> None:
        target_pgid = pgid or pid
        if target_pgid > 0:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                try:
                    os.killpg(target_pgid, sig)
                except (ProcessLookupError, PermissionError):
                    try:
                        os.kill(pid, sig)
                    except (ProcessLookupError, PermissionError):
                        pass
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and _pid_alive(pid):
                    time.sleep(0.05)
                if not _pid_alive(pid):
                    break
        if self._proc is not None:
            try:
                self._proc.wait(timeout=1.0)
            except Exception:
                pass
            self._proc = None

    def stop(self) -> dict[str, Any]:
        """Cleanly terminate the managed mitmdump process group."""
        state = self._load_state()
        pid = int(state.get("pid") or 0)
        pgid = int(state.get("pgid") or pid)
        was_running = _pid_alive(pid)
        if pid:
            self._terminate_pid(pid, pgid)
        if state:
            state["running"] = False
            state["stopped_at"] = utc_now_iso()
            self._save_state(state)
        return {
            "mission_id": self.mission_id,
            "stopped": True,
            "was_running": was_running,
            "captured_count": self.store.count_captured_traffic(self.mission_id),
        }

    def __enter__(self) -> ProxyCaptureDaemon:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def _cli(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="proxy_capture", description="Managed mitmproxy capture daemon for Bounties Hunter")
    ap.add_argument("subcommand", choices=("start", "status", "stop", "set-account"))
    ap.add_argument("--mission-id", required=True)
    ap.add_argument("--mission-dir", required=True)
    ap.add_argument("--allow-host", action="append", default=[])
    ap.add_argument("--allow-url", action="append", default=[])
    ap.add_argument("--exclude-host", action="append", default=[])
    ap.add_argument("--account-label", default="anonymous")
    ap.add_argument("--port", type=int, default=0)
    args = ap.parse_args(argv)

    allowlist = Allowlist(
        mission_id=args.mission_id,
        hosts=list(args.allow_host),
        urls=list(args.allow_url),
        excluded_hosts=list(args.exclude_host),
    )
    daemon = ProxyCaptureDaemon(
        mission_id=args.mission_id,
        mission_dir=args.mission_dir,
        allowlist=allowlist,
        port=args.port,
        default_account_label=args.account_label,
    )
    if args.subcommand == "start":
        out = daemon.start()
    elif args.subcommand == "status":
        out = daemon.status()
    elif args.subcommand == "set-account":
        label = daemon.set_account_label(args.account_label)
        out = {"mission_id": args.mission_id, "account_label": label}
    else:
        out = daemon.stop()
    json.dump(out, sys.stdout, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli())
