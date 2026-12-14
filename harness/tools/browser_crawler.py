"""Playwright Stateful SPA Crawler & UI "Login Once" Assisted Session Broker (TASK-11).

Provides two core capabilities for RedLoom:
1. **Autonomous Headless SPA Crawler (`BrowserCrawler`)**:
   Drives React/Next.js/Vue/Angular SPAs through `ProxyCaptureDaemon` (`mitmproxy`),
   strictly enforces `ScopeGuard`, inspects accessibility snapshots, clicks safe
   navigation tabs/menus/modals, submits read-only search/filter forms, skips
   destructive buttons (`delete`, `remove`, `close account`, `purchase`, `transfer`,
   `logout`), and records every loaded script URL (for TASK-12 `js_reverse.py`) and
   triggered XHR/Fetch/GraphQL call.
2. **Operator-Assisted Login ("Login Once") Session Broker (`AssistedSessionBroker`)**:
   Launches a headed Chromium/Chrome window routed through the mission's `mitmproxy`
   so the operator can sign in manually (respecting CAPTCHAs, 2FA, and SSO). On
   "Capture Session", exports Playwright `storage_state` (cookies + `localStorage` +
   `sessionStorage`) plus observed `Authorization`/CSRF headers into the `0600`
   Session Vault (`<mission_dir>/sessions.json`) tagged `account_a` or `account_b`,
   and records non-secret metadata + expiry timestamp in `session_vault_refs`.
"""

from __future__ import annotations

import argparse
import base64
import glob
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from harness.core.api_graph import DirectedApiGraph
from harness.core.memory import MissionStore
from harness.models import Allowlist, utc_now_iso
from harness.tools._playwright_worker import (
    DEFAULT_DESTRUCTIVE_PATTERNS,
    compile_destructive_patterns,
    is_destructive_element,
)
from harness.tools.mitm_capture_addon import _atomic_write_0600
from harness.tools.proxy_capture import ProxyCaptureDaemon, build_scope_policy

WORKER_SCRIPT = Path(__file__).resolve().parent / "_playwright_worker.py"
DEFAULT_PLAYWRIGHT_PYTHON_CANDIDATES: tuple[str, ...] = (
    "~/.tools/venvs/playwright/bin/python",
    "~/.tools/venvs/theharvester/bin/python",
)
DEFAULT_BROWSER_EXECUTABLES: tuple[str, ...] = (
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
)
DEFAULT_LOCAL_BROWSER_AGENT_DIR = "~/Desktop/github_repos/local-browser-agent"
CANONICAL_ACCOUNT_SLOTS: tuple[str, ...] = ("account_a", "account_b")


def detect_desktop_env() -> dict[str, str]:
    """Detect X11/Wayland display variables so headed Chromium opens on desktop even from SSH/daemons."""
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return {}
    uid = os.getuid()
    run_dir = f"/run/user/{uid}"
    env: dict[str, str] = {}
    if os.path.exists(f"{run_dir}/wayland-0"):
        env["XDG_RUNTIME_DIR"] = run_dir
        env["WAYLAND_DISPLAY"] = "wayland-0"
    if os.path.exists("/tmp/.X11-unix/X0"):
        env["DISPLAY"] = ":0"
        auth = sorted(glob.glob(f"{run_dir}/.mutter-Xwaylandauth.*")) or sorted(
            glob.glob(f"{run_dir}/gdm/Xauthority")
        )
        if auth:
            env["XAUTHORITY"] = auth[-1]
    return env


def _python_has_playwright(py_path: Path) -> bool:
    if not (py_path.exists() and os.access(py_path, os.X_OK)):
        return False
    try:
        probe = subprocess.run(
            [str(py_path), "-c", "import playwright.sync_api"],
            capture_output=True,
            timeout=8,
        )
        return probe.returncode == 0
    except Exception:
        return False


def resolve_playwright_python(explicit: str | Path | None = None) -> Path | None:
    """Locate a Python interpreter with `playwright` installed."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_py = os.environ.get("BH_PLAYWRIGHT_PYTHON", "").strip()
    if env_py:
        candidates.append(Path(env_py).expanduser())
    candidates.append(Path(sys.executable))
    for raw in DEFAULT_PLAYWRIGHT_PYTHON_CANDIDATES:
        candidates.append(Path(raw).expanduser())

    seen: set[str] = set()
    for cand in candidates:
        key = str(cand)
        if key in seen:
            continue
        seen.add(key)
        if _python_has_playwright(cand):
            return cand
    return None


def resolve_browser_executable(explicit: str | Path | None = None) -> Path | None:
    """Locate a Chromium/Chrome executable usable by Playwright."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_bin = os.environ.get("BH_CHROME_BIN", "").strip()
    if env_bin:
        candidates.append(Path(env_bin).expanduser())
    # Check Playwright's own cached chromium binary first if present
    cache_root = Path("~/.cache/ms-playwright").expanduser()
    if cache_root.exists():
        for match in sorted(cache_root.glob("chromium-*/chrome-linux*/chrome"), reverse=True):
            candidates.append(match)
    for raw in DEFAULT_BROWSER_EXECUTABLES:
        candidates.append(Path(raw))
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            candidates.append(Path(found))

    for cand in candidates:
        if cand.exists() and os.access(cand, os.X_OK):
            return cand
    return None


def resolve_local_browser_agent_dir(explicit: str | Path | None = None) -> Path | None:
    """Locate optional local-browser-agent installation for AI-driven complex UI mode."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env_dir = os.environ.get("BH_LOCAL_BROWSER_AGENT_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser())
    candidates.append(Path(DEFAULT_LOCAL_BROWSER_AGENT_DIR).expanduser())
    for cand in candidates:
        if (cand / "browser_agent" / "cli.py").exists() and (cand / ".venv" / "bin" / "python").exists():
            return cand
    return None


def _decode_jwt_exp(token: str) -> float | None:
    """Extract numeric `exp` claim from a JWT or `Bearer <jwt>` string without verifying signature."""
    raw = (token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    parts = raw.split(".")
    if len(parts) != 3:
        return None
    try:
        payload_b64 = parts[1]
        pad = "=" * ((4 - len(payload_b64) % 4) % 4)
        decoded = base64.urlsafe_b64decode(payload_b64 + pad)
        data = json.loads(decoded.decode("utf-8"))
        exp = data.get("exp")
        if isinstance(exp, (int, float)) and exp > 0:
            return float(exp)
    except Exception:
        return None
    return None


def compute_session_expiry(
    *,
    headers: dict[str, str] | None = None,
    storage_state: dict[str, Any] | None = None,
    session_storage: dict[str, dict[str, str]] | None = None,
) -> str | None:
    """Compute an ISO-8601 UTC expiry timestamp from JWT `exp` claims and cookie `expires`."""
    jwt_exps: list[float] = []
    cookie_exps: list[float] = []

    for val in (headers or {}).values():
        exp = _decode_jwt_exp(str(val))
        if exp is not None:
            jwt_exps.append(exp)

    if isinstance(storage_state, dict):
        for cookie in storage_state.get("cookies") or []:
            if not isinstance(cookie, dict):
                continue
            exp = cookie.get("expires")
            if isinstance(exp, (int, float)) and exp > 0:
                cookie_exps.append(float(exp))
            jwt_e = _decode_jwt_exp(str(cookie.get("value") or ""))
            if jwt_e is not None:
                jwt_exps.append(jwt_e)
        for origin_obj in storage_state.get("origins") or []:
            if not isinstance(origin_obj, dict):
                continue
            for item in origin_obj.get("localStorage") or []:
                if isinstance(item, dict):
                    jwt_e = _decode_jwt_exp(str(item.get("value") or ""))
                    if jwt_e is not None:
                        jwt_exps.append(jwt_e)

    for origin_map in (session_storage or {}).values():
        if isinstance(origin_map, dict):
            for val in origin_map.values():
                jwt_e = _decode_jwt_exp(str(val))
                if jwt_e is not None:
                    jwt_exps.append(jwt_e)

    chosen: float | None = None
    if jwt_exps:
        # Earliest JWT expiry governs when bearer auth will fail
        chosen = min(jwt_exps)
    elif cookie_exps:
        chosen = max(cookie_exps)

    if chosen is None:
        return None
    try:
        return datetime.fromtimestamp(chosen, tz=timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def _is_expired_iso(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt <= datetime.now(timezone.utc)
    except ValueError:
        return False


def _load_vault_raw(vault_path: Path) -> dict[str, Any]:
    if not vault_path.exists():
        return {"accounts": {}}
    try:
        data = json.loads(vault_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            if not isinstance(data.get("accounts"), dict):
                data["accounts"] = {}
            return data
    except (OSError, ValueError):
        pass
    return {"accounts": {}}


def save_captured_session(
    *,
    mission_id: str,
    mission_dir: str | Path,
    account_label: str,
    origin: str,
    storage_state: dict[str, Any] | None = None,
    session_storage: dict[str, dict[str, str]] | None = None,
    headers: dict[str, str] | None = None,
    csrf_tokens: dict[str, str] | None = None,
    captured_at: str | None = None,
) -> dict[str, Any]:
    """Persist Playwright storage_state + observed auth headers into 0600 `sessions.json` and SQLite refs.

    Returns safe non-secret metadata suitable for API/UI responses.
    """
    m_dir = Path(mission_dir)
    m_dir.mkdir(parents=True, exist_ok=True)
    vault_path = m_dir / "sessions.json"
    label = (account_label or "account_a").strip().lower() or "account_a"
    now = captured_at or utc_now_iso()

    vault_data = _load_vault_raw(vault_path)
    existing = vault_data["accounts"].get(label)
    acct: dict[str, Any] = dict(existing) if isinstance(existing, dict) else {}
    acct_headers: dict[str, str] = dict(acct.get("headers") or {})
    acct_cookies: dict[str, str] = dict(acct.get("cookies") or {})
    acct_csrf: dict[str, str] = dict(acct.get("csrf_tokens") or {})

    if headers:
        for k, v in headers.items():
            if k and v:
                acct_headers[str(k)] = str(v)
    if csrf_tokens:
        for k, v in csrf_tokens.items():
            if k and v:
                acct_csrf[str(k)] = str(v)

    clean_storage = dict(storage_state or {})
    if session_storage:
        clean_storage["session_storage"] = session_storage

    for c in clean_storage.get("cookies") or []:
        if isinstance(c, dict) and c.get("name"):
            acct_cookies[str(c["name"])] = str(c.get("value") or "")

    expires_at = compute_session_expiry(
        headers=acct_headers,
        storage_state=clean_storage,
        session_storage=session_storage,
    )

    acct["origin"] = origin or acct.get("origin") or ""
    acct["headers"] = acct_headers
    acct["cookies"] = acct_cookies
    acct["csrf_tokens"] = acct_csrf
    if clean_storage:
        acct["storage_state"] = clean_storage
    acct["captured_at"] = now
    acct["updated_at"] = now
    if expires_at:
        acct["expires_at"] = expires_at

    vault_data["accounts"][label] = acct
    _atomic_write_0600(vault_path, json.dumps(vault_data, indent=2, sort_keys=True) + "\n")

    token_kinds: list[str] = []
    if any(k.lower() == "authorization" for k in acct_headers):
        token_kinds.append("bearer_or_auth")
    if any(k.lower() != "authorization" for k in acct_headers):
        token_kinds.append("api_key_header")
    if acct_cookies:
        token_kinds.append("cookie")
    if acct_csrf:
        token_kinds.append("csrf")
    if clean_storage:
        token_kinds.append("playwright_storage_state")

    store = MissionStore(m_dir)
    if store.get_mission(mission_id) is None:
        store.create_mission(
            mission_id=mission_id,
            prompt="Assisted session capture",
            target=origin or "http://127.0.0.1",
        )
    store.upsert_session_vault_ref(
        mission_id=mission_id,
        account_label=label,
        vault_path=str(vault_path),
        origin=acct["origin"],
        token_kinds=sorted(set(token_kinds)),
        cookie_names=sorted(acct_cookies.keys()),
        header_names=sorted(set(list(acct_headers.keys()) + list(acct_csrf.keys()))),
        captured_at=now,
        expires_at=expires_at,
    )

    return {
        "account_label": label,
        "captured": True,
        "origin": acct["origin"],
        "captured_at": now,
        "expires_at": expires_at,
        "is_expired": _is_expired_iso(expires_at),
        "cookie_count": len(acct_cookies),
        "cookie_names": sorted(acct_cookies.keys()),
        "header_names": sorted(set(list(acct_headers.keys()) + list(acct_csrf.keys()))),
        "has_auth_header": any(k.lower() == "authorization" for k in acct_headers),
        "has_storage_state": bool(clean_storage),
        "token_kinds": sorted(set(token_kinds)),
        "vault_path": str(vault_path),
    }


def list_mission_sessions(
    *,
    mission_id: str,
    mission_dir: str | Path,
) -> dict[str, Any]:
    """Return safe, non-secret status metadata for all sessions (including Account A / B slots)."""
    m_dir = Path(mission_dir)
    vault_path = m_dir / "sessions.json"
    vault_data = _load_vault_raw(vault_path)
    accounts_raw: dict[str, Any] = vault_data.get("accounts") or {}

    db_refs: dict[str, dict[str, Any]] = {}
    if (m_dir / "mission.db").exists():
        try:
            store = MissionStore(m_dir)
            for ref in store.list_session_vault_refs(mission_id):
                db_refs[str(ref.get("account_label") or "")] = ref
        except Exception:
            pass

    all_labels = list(CANONICAL_ACCOUNT_SLOTS)
    for lbl in sorted(set(list(accounts_raw.keys()) + list(db_refs.keys()))):
        if lbl and lbl not in all_labels:
            all_labels.append(lbl)

    accounts_out: dict[str, dict[str, Any]] = {}
    sessions_list: list[dict[str, Any]] = []
    for label in all_labels:
        acct = accounts_raw.get(label) if isinstance(accounts_raw.get(label), dict) else None
        ref = db_refs.get(label)
        if acct is None and ref is None:
            entry = {
                "account_label": label,
                "captured": False,
                "origin": "",
                "captured_at": None,
                "expires_at": None,
                "is_expired": False,
                "cookie_count": 0,
                "cookie_names": [],
                "header_names": [],
                "has_auth_header": False,
                "has_storage_state": False,
                "token_kinds": [],
            }
        else:
            headers = dict((acct or {}).get("headers") or {})
            cookies = dict((acct or {}).get("cookies") or {})
            csrf = dict((acct or {}).get("csrf_tokens") or {})
            storage = (acct or {}).get("storage_state")
            captured_at = (acct or {}).get("captured_at") or (acct or {}).get("updated_at") or (ref or {}).get("captured_at")
            expires_at = (acct or {}).get("expires_at") or (ref or {}).get("expires_at")
            cookie_names = sorted(cookies.keys()) if cookies else list((ref or {}).get("cookie_names") or [])
            header_names = (
                sorted(set(list(headers.keys()) + list(csrf.keys())))
                if (headers or csrf)
                else list((ref or {}).get("header_names") or [])
            )
            token_kinds = list((ref or {}).get("token_kinds") or [])
            if not token_kinds:
                if any(k.lower() == "authorization" for k in headers):
                    token_kinds.append("bearer_or_auth")
                if cookies:
                    token_kinds.append("cookie")
                if storage:
                    token_kinds.append("playwright_storage_state")
            entry = {
                "account_label": label,
                "captured": bool(cookies or headers or storage or ref),
                "origin": str((acct or {}).get("origin") or (ref or {}).get("origin") or ""),
                "captured_at": captured_at,
                "expires_at": expires_at,
                "is_expired": _is_expired_iso(expires_at),
                "cookie_count": len(cookie_names),
                "cookie_names": cookie_names,
                "header_names": header_names,
                "has_auth_header": any(h.lower() == "authorization" for h in header_names),
                "has_storage_state": bool(storage),
                "token_kinds": sorted(set(token_kinds)),
            }
        accounts_out[label] = entry
        sessions_list.append(entry)

    return {
        "mission_id": mission_id,
        "vault_path": str(vault_path),
        "accounts": accounts_out,
        "sessions": sessions_list,
    }


def load_account_browser_context(
    *,
    mission_dir: str | Path,
    account_label: str,
) -> tuple[dict[str, Any] | None, dict[str, dict[str, str]], dict[str, str]]:
    """Load Playwright storage_state, session_storage, and extra auth headers for an account."""
    vault_path = Path(mission_dir) / "sessions.json"
    vault_data = _load_vault_raw(vault_path)
    acct = (vault_data.get("accounts") or {}).get(account_label)
    if not isinstance(acct, dict):
        return None, {}, {}

    extra_headers: dict[str, str] = {}
    for k, v in (acct.get("headers") or {}).items():
        if k and v:
            extra_headers[str(k)] = str(v)
    for k, v in (acct.get("csrf_tokens") or {}).items():
        if k and v and k not in extra_headers:
            extra_headers[str(k)] = str(v)

    raw_storage = acct.get("storage_state")
    session_storage: dict[str, dict[str, str]] = {}
    playwright_storage: dict[str, Any] | None = None
    if isinstance(raw_storage, dict):
        session_storage = dict(raw_storage.get("session_storage") or {})
        playwright_storage = {
            "cookies": list(raw_storage.get("cookies") or []),
            "origins": list(raw_storage.get("origins") or []),
        }
    elif acct.get("cookies") and acct.get("origin"):
        # Synthesize minimal Playwright storage_state from flat cookies captured by mitmproxy
        parsed = urlparse(str(acct["origin"]))
        host = parsed.hostname or ""
        if host:
            playwright_storage = {
                "cookies": [
                    {
                        "name": str(ck),
                        "value": str(cv),
                        "domain": host,
                        "path": "/",
                        "httpOnly": False,
                        "secure": parsed.scheme == "https",
                        "sameSite": "Lax",
                    }
                    for ck, cv in (acct.get("cookies") or {}).items()
                ],
                "origins": [],
            }

    return playwright_storage, session_storage, extra_headers


@dataclass
class ActiveAssistedLogin:
    session_id: str
    mission_id: str
    mission_dir: Path
    account_label: str
    target_url: str
    proxy_url: str
    control_dir: Path
    proc: subprocess.Popen[bytes]
    owned_proxy: ProxyCaptureDaemon | None = None
    started_at: str = field(default_factory=utc_now_iso)


class AssistedSessionBroker:
    """Manages operator-assisted 'Login Once' headed Chromium sessions per mission."""

    def __init__(
        self,
        runtime_dir: str | Path,
        *,
        playwright_python: str | Path | None = None,
        browser_executable: str | Path | None = None,
    ) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.playwright_python = playwright_python
        self.browser_executable = browser_executable
        self._lock = threading.Lock()
        self._active: dict[str, ActiveAssistedLogin] = {}  # key: f"{mission_id}:{account_label}"

    def _mission_dir(self, mission_id: str, mission_dir: str | Path | None = None) -> Path:
        if mission_dir is not None:
            p = Path(mission_dir)
        else:
            p = self.runtime_dir / "missions" / mission_id
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _key(self, mission_id: str, account_label: str) -> str:
        return f"{mission_id}:{(account_label or 'account_a').strip().lower()}"

    def active_summary(self, mission_id: str | None = None) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        with self._lock:
            stale: list[str] = []
            for key, sess in self._active.items():
                if sess.proc.poll() is not None:
                    stale.append(key)
                    continue
                if mission_id and sess.mission_id != mission_id:
                    continue
                out.append(
                    {
                        "session_id": sess.session_id,
                        "mission_id": sess.mission_id,
                        "account_label": sess.account_label,
                        "target_url": sess.target_url,
                        "proxy_url": sess.proxy_url,
                        "started_at": sess.started_at,
                        "status": "browser_open",
                    }
                )
            for key in stale:
                self._cleanup_entry(self._active.pop(key))
        return out

    def _cleanup_entry(self, entry: ActiveAssistedLogin) -> None:
        try:
            if entry.proc.poll() is None:
                entry.proc.terminate()
                try:
                    entry.proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    entry.proc.kill()
        except Exception:
            pass
        if entry.owned_proxy is not None:
            try:
                entry.owned_proxy.stop()
            except Exception:
                pass
        try:
            shutil.rmtree(entry.control_dir, ignore_errors=True)
        except Exception:
            pass

    def start(
        self,
        *,
        target_url: str,
        account_label: str = "account_a",
        mission_id: str = "default",
        mission_dir: str | Path | None = None,
        allowlist: Allowlist | None = None,
        proxy_url: str | None = None,
        headless: bool = False,
        ready_timeout_s: float = 15.0,
    ) -> dict[str, Any]:
        """Launch a headed Chromium window routed through mitmproxy for manual operator login."""
        url = (target_url or "").strip()
        if not url:
            raise ValueError("target_url is required")
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        label = (account_label or "account_a").strip().lower() or "account_a"
        m_dir = self._mission_dir(mission_id, mission_dir)

        py_bin = resolve_playwright_python(self.playwright_python)
        if py_bin is None:
            raise RuntimeError(
                "Playwright Python interpreter not found (checked current venv, ~/.tools/venvs/playwright, ~/.tools/venvs/theharvester)"
            )
        browser_bin = resolve_browser_executable(self.browser_executable)

        parsed = urlparse(url)
        host = parsed.hostname or ""
        effective_allowlist = allowlist or Allowlist(
            mission_id=mission_id,
            hosts=[host] if host else [],
            urls=[url],
        )
        scope_policy = build_scope_policy(effective_allowlist)

        # Cancel any prior active login for this mission + account_label
        key = self._key(mission_id, label)
        with self._lock:
            prev = self._active.pop(key, None)
        if prev is not None:
            self._cleanup_entry(prev)

        owned_proxy: ProxyCaptureDaemon | None = None
        effective_proxy_url = (proxy_url or "").strip()
        if not effective_proxy_url:
            # Reuse existing mission proxy if alive, else start one
            try:
                daemon = ProxyCaptureDaemon(
                    mission_id=mission_id,
                    mission_dir=m_dir,
                    allowlist=effective_allowlist,
                    default_account_label=label,
                )
                st = daemon.status()
                if st.get("running") and st.get("proxy_url"):
                    daemon.set_account_label(label)
                    effective_proxy_url = str(st["proxy_url"])
                else:
                    st = daemon.start()
                    effective_proxy_url = str(st.get("proxy_url") or "")
                    owned_proxy = daemon
            except Exception:
                # Proceed without proxy if mitmdump is unavailable in minimal test environments
                effective_proxy_url = ""

        session_id = f"login-{uuid.uuid4().hex[:10]}"
        control_dir = Path(tempfile.mkdtemp(prefix=f"rl_{session_id}_", dir=str(m_dir)))
        os.chmod(control_dir, 0o700)

        cfg = {
            "target_url": url,
            "proxy_url": effective_proxy_url,
            "scope_policy": scope_policy,
            "control_dir": str(control_dir),
            "headless": bool(headless),
            "executable_path": str(browser_bin) if browser_bin else "",
            "max_wait_s": 900,
        }
        cfg_file = control_dir / "config.json"
        _atomic_write_0600(cfg_file, json.dumps(cfg, indent=2) + "\n")

        env = dict(os.environ)
        if not headless:
            env.update(detect_desktop_env())

        proc = subprocess.Popen(
            [str(py_bin), str(WORKER_SCRIPT), "assisted-login", "--config-file", str(cfg_file)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )

        ready_file = control_dir / "ready.json"
        err_file = control_dir / "error.txt"
        deadline = time.monotonic() + ready_timeout_s
        while time.monotonic() < deadline:
            if ready_file.exists():
                break
            if proc.poll() is not None:
                err_txt = err_file.read_text(encoding="utf-8").strip() if err_file.exists() else f"exit={proc.returncode}"
                if owned_proxy is not None:
                    owned_proxy.stop()
                shutil.rmtree(control_dir, ignore_errors=True)
                raise RuntimeError(f"Assisted-login browser failed to start: {err_txt}")
            time.sleep(0.15)

        if not ready_file.exists():
            try:
                proc.terminate()
            except Exception:
                pass
            if owned_proxy is not None:
                owned_proxy.stop()
            shutil.rmtree(control_dir, ignore_errors=True)
            raise TimeoutError(f"Assisted-login browser did not become ready within {ready_timeout_s}s")

        entry = ActiveAssistedLogin(
            session_id=session_id,
            mission_id=mission_id,
            mission_dir=m_dir,
            account_label=label,
            target_url=url,
            proxy_url=effective_proxy_url,
            control_dir=control_dir,
            proc=proc,
            owned_proxy=owned_proxy,
        )
        with self._lock:
            self._active[key] = entry

        return {
            "status": "browser_open",
            "session_id": session_id,
            "mission_id": mission_id,
            "account_label": label,
            "target_url": url,
            "proxy_url": effective_proxy_url,
            "started_at": entry.started_at,
        }

    def capture(
        self,
        *,
        account_label: str = "account_a",
        mission_id: str = "default",
        session_id: str | None = None,
        timeout_s: float = 12.0,
    ) -> dict[str, Any]:
        """Trigger session capture on the open browser and save into 0600 Session Vault."""
        label = (account_label or "account_a").strip().lower() or "account_a"
        key = self._key(mission_id, label)

        with self._lock:
            entry = self._active.get(key)
            if entry is None and session_id:
                for k, v in self._active.items():
                    if v.session_id == session_id:
                        entry = v
                        key = k
                        break

        if entry is None:
            raise LookupError(f"No active assisted-login browser for mission={mission_id!r}, account={label!r}")

        capture_cmd = entry.control_dir / "capture.cmd"
        done_file = entry.control_dir / "captured.ok"
        bundle_file = entry.control_dir / "captured_bundle.json"
        _atomic_write_0600(capture_cmd, utc_now_iso() + "\n")

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if done_file.exists() and bundle_file.exists():
                break
            if entry.proc.poll() is not None and not bundle_file.exists():
                break
            time.sleep(0.1)

        try:
            if not bundle_file.exists():
                raise RuntimeError("Assisted-login browser closed before session capture completed")
            bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
            meta = save_captured_session(
                mission_id=entry.mission_id,
                mission_dir=entry.mission_dir,
                account_label=entry.account_label,
                origin=str(bundle.get("origin") or entry.target_url),
                storage_state=bundle.get("storage_state") or {},
                session_storage=bundle.get("session_storage") or {},
                headers=bundle.get("headers") or {},
                csrf_tokens=bundle.get("csrf_tokens") or {},
                captured_at=bundle.get("captured_at"),
            )
            return {
                "status": "captured",
                "session_id": entry.session_id,
                "mission_id": entry.mission_id,
                **meta,
            }
        finally:
            with self._lock:
                popped = self._active.pop(key, None)
            if popped is not None:
                self._cleanup_entry(popped)

    def cancel(
        self,
        *,
        account_label: str = "account_a",
        mission_id: str = "default",
        session_id: str | None = None,
    ) -> dict[str, Any]:
        label = (account_label or "account_a").strip().lower() or "account_a"
        key = self._key(mission_id, label)
        with self._lock:
            entry = self._active.pop(key, None)
            if entry is None and session_id:
                for k, v in list(self._active.items()):
                    if v.session_id == session_id:
                        entry = self._active.pop(k)
                        break
        if entry is None:
            return {"status": "not_running", "mission_id": mission_id, "account_label": label}
        try:
            _atomic_write_0600(entry.control_dir / "stop.cmd", utc_now_iso() + "\n")
        except Exception:
            pass
        self._cleanup_entry(entry)
        return {
            "status": "cancelled",
            "session_id": entry.session_id,
            "mission_id": entry.mission_id,
            "account_label": entry.account_label,
        }

    def list_sessions(
        self,
        *,
        mission_id: str = "default",
        mission_dir: str | Path | None = None,
    ) -> dict[str, Any]:
        m_dir = self._mission_dir(mission_id, mission_dir)
        data = list_mission_sessions(mission_id=mission_id, mission_dir=m_dir)
        data["active_logins"] = self.active_summary(mission_id=mission_id)
        return data

    def shutdown_all(self) -> None:
        with self._lock:
            entries = list(self._active.values())
            self._active.clear()
        for entry in entries:
            self._cleanup_entry(entry)


class BrowserCrawler:
    """Autonomous headless Playwright SPA crawler routed through ProxyCaptureDaemon."""

    def __init__(
        self,
        *,
        mission_id: str,
        mission_dir: str | Path,
        allowlist: Allowlist,
        account_label: str = "anonymous",
        proxy_url: str | None = None,
        auto_proxy: bool = True,
        playwright_python: str | Path | None = None,
        browser_executable: str | Path | None = None,
    ) -> None:
        self.mission_id = mission_id
        self.mission_dir = Path(mission_dir)
        self.mission_dir.mkdir(parents=True, exist_ok=True)
        self.allowlist = allowlist
        self.account_label = (account_label or "anonymous").strip().lower() or "anonymous"
        self.proxy_url = (proxy_url or "").strip()
        self.auto_proxy = auto_proxy
        self.playwright_python = playwright_python
        self.browser_executable = browser_executable

    def crawl(
        self,
        start_url: str,
        *,
        max_pages: int = 15,
        max_clicks_per_page: int = 12,
        rate_limit_ms: int = 150,
        wait_after_action_ms: int = 350,
        timeout_ms: int = 15000,
        headless: bool = True,
        extra_destructive_patterns: list[str] | None = None,
        rebuild_api_graph: bool = True,
        process_timeout_s: float = 180.0,
    ) -> dict[str, Any]:
        """Run an autonomous SPA crawl routed through mitmproxy and update the API graph."""
        py_bin = resolve_playwright_python(self.playwright_python)
        if py_bin is None:
            raise RuntimeError(
                "Playwright Python interpreter not found (checked current venv, ~/.tools/venvs/playwright, ~/.tools/venvs/theharvester)"
            )
        browser_bin = resolve_browser_executable(self.browser_executable)

        owned_proxy: ProxyCaptureDaemon | None = None
        effective_proxy = self.proxy_url
        if not effective_proxy and self.auto_proxy:
            daemon = ProxyCaptureDaemon(
                mission_id=self.mission_id,
                mission_dir=self.mission_dir,
                allowlist=self.allowlist,
                default_account_label=self.account_label,
            )
            st = daemon.status()
            if st.get("running") and st.get("proxy_url"):
                daemon.set_account_label(self.account_label)
                effective_proxy = str(st["proxy_url"])
            else:
                st = daemon.start()
                effective_proxy = str(st.get("proxy_url") or "")
                owned_proxy = daemon

        tmp_dir = Path(tempfile.mkdtemp(prefix="rl_crawl_", dir=str(self.mission_dir)))
        os.chmod(tmp_dir, 0o700)
        try:
            storage_state, session_storage, extra_headers = load_account_browser_context(
                mission_dir=self.mission_dir,
                account_label=self.account_label,
            )
            storage_file = ""
            if storage_state:
                sf = tmp_dir / "storage_state.json"
                _atomic_write_0600(sf, json.dumps(storage_state))
                storage_file = str(sf)

            cfg = {
                "start_url": start_url,
                "proxy_url": effective_proxy,
                "scope_policy": build_scope_policy(self.allowlist),
                "storage_state_path": storage_file,
                "session_storage": session_storage,
                "extra_headers": extra_headers,
                "max_pages": int(max_pages),
                "max_clicks_per_page": int(max_clicks_per_page),
                "rate_limit_ms": int(rate_limit_ms),
                "wait_after_action_ms": int(wait_after_action_ms),
                "timeout_ms": int(timeout_ms),
                "crawl_budget_s": max(15.0, float(process_timeout_s) - 15.0),
                "headless": bool(headless),
                "executable_path": str(browser_bin) if browser_bin else "",
                "destructive_patterns": list(extra_destructive_patterns or []),
            }
            cfg_file = tmp_dir / "crawl_config.json"
            _atomic_write_0600(cfg_file, json.dumps(cfg, indent=2) + "\n")

            env = dict(os.environ)
            if not headless:
                env.update(detect_desktop_env())

            proc = subprocess.run(
                [str(py_bin), str(WORKER_SCRIPT), "crawl", "--config-file", str(cfg_file)],
                capture_output=True,
                text=True,
                timeout=process_timeout_s,
                env=env,
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or "").strip()[:1000]
                raise RuntimeError(f"Playwright crawl failed (exit {proc.returncode}): {err_msg}")

            raw_out = (proc.stdout or "").strip()
            result = json.loads(raw_out)
            result["mission_id"] = self.mission_id
            result["account_label"] = self.account_label

            # Persist crawl artifact (including script_urls for TASK-12 js_reverse.py)
            artifact_path = self.mission_dir / f"browser_crawl_{self.account_label}.json"
            artifact_path.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            result["artifact_path"] = str(artifact_path)

            # Give mitmproxy a short beat to flush WAL writes, then refresh DirectedApiGraph
            if rebuild_api_graph and (self.mission_dir / "mission.db").exists():
                time.sleep(0.25)
                try:
                    store = MissionStore(self.mission_dir)
                    graph = DirectedApiGraph(store, self.mission_id)
                    graph_stats = graph.ingest_from_store()
                    spec_path = graph.export_openapi()
                    result["api_graph"] = {
                        "endpoints_upserted": graph_stats.get("endpoints_upserted", 0),
                        "identifiers_harvested": graph_stats.get("identifiers_harvested", 0),
                        "openapi_path": str(spec_path),
                    }
                except Exception as exc:
                    result["api_graph_error"] = f"{type(exc).__name__}: {exc}"

            return result
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            if owned_proxy is not None:
                owned_proxy.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="RedLoom Playwright Stateful SPA Crawler (TASK-11)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_crawl = sub.add_parser("crawl", help="Run autonomous headless SPA crawl through mitmproxy")
    p_crawl.add_argument("target", help="Starting in-scope URL")
    p_crawl.add_argument("--mission-id", default="cli-crawl")
    p_crawl.add_argument("--mission-dir", default="")
    p_crawl.add_argument("--account", default="anonymous")
    p_crawl.add_argument("--proxy-url", default="")
    p_crawl.add_argument("--no-proxy", action="store_true")
    p_crawl.add_argument("--max-pages", type=int, default=15)
    p_crawl.add_argument("--max-clicks", type=int, default=12)
    p_crawl.add_argument("--rate-limit-ms", type=int, default=150)
    p_crawl.add_argument("--timeout-ms", type=int, default=15000)
    p_crawl.add_argument("--headed", action="store_true")
    p_crawl.add_argument("--no-api-graph", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "crawl":
        target = args.target.strip()
        if not target.startswith(("http://", "https://")):
            target = "https://" + target
        parsed = urlparse(target)
        host = parsed.hostname or ""
        m_dir = Path(args.mission_dir) if args.mission_dir else Path(tempfile.mkdtemp(prefix="rl_cli_crawl_"))
        crawler = BrowserCrawler(
            mission_id=args.mission_id,
            mission_dir=m_dir,
            allowlist=Allowlist(mission_id=args.mission_id, hosts=[host] if host else [], urls=[target]),
            account_label=args.account,
            proxy_url=args.proxy_url,
            auto_proxy=not args.no_proxy,
        )
        res = crawler.crawl(
            target,
            max_pages=args.max_pages,
            max_clicks_per_page=args.max_clicks,
            rate_limit_ms=args.rate_limit_ms,
            timeout_ms=args.timeout_ms,
            headless=not args.headed,
            rebuild_api_graph=not args.no_api_graph,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    return 2


__all__ = [
    "ActiveAssistedLogin",
    "AssistedSessionBroker",
    "BrowserCrawler",
    "CANONICAL_ACCOUNT_SLOTS",
    "DEFAULT_DESTRUCTIVE_PATTERNS",
    "compile_destructive_patterns",
    "compute_session_expiry",
    "detect_desktop_env",
    "is_destructive_element",
    "list_mission_sessions",
    "load_account_browser_context",
    "resolve_browser_executable",
    "resolve_local_browser_agent_dir",
    "resolve_playwright_python",
    "save_captured_session",
]

if __name__ == "__main__":
    raise SystemExit(main())
