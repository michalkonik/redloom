"""Persistent per-target Markdown Profile Library (`~/.tools/profiles/<slug>.md`).

Every pen-test creates or updates a permanent, human-readable Markdown profile for the
target application/device:
  1. Initial deep assessment (Phase 0) documents architecture, tech stack, ports,
     endpoints, and generates an optimal pen-test plan selecting relevant tools and
     secondary harnesses.
  2. Every subsequent relevant finding, discovered asset, or tool/harness execution
     incrementally enriches the `.md` file, updating its `Last Updated` timestamp and
     tracking every tool / secondary harness used to gather data.
  3. Re-testing an already-profiled target loads its existing `.md` profile as prior
     knowledge and continues incrementing the same file.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


SECONDARY_HARNESS_NAMES: frozenset[str] = frozenset(
    {
        "strix",
        "strixctl",
        "deep_exploit",
        "strix_orchestration",
        "shannon",
        "stride_gpt",
        "stride-gpt",
        "vulnhuntr",
        "hexstrike_mcp",
        "hexstrike-ai",
        "promptfoo",
        "garak",
        "routersploit",
        "emba",
    }
)


BOUNTY_ID_RE = re.compile(r"\b(BP-\d{4})\b", re.IGNORECASE)
PROFILE_ID_RE = re.compile(r"\b((?:BP-\d{4}-)?APP-\d{2,4})\b", re.IGNORECASE)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_profile_target(target: str) -> str:
    """Normalize a target URL/host/CIDR into a stable canonical identifier."""
    t = (target or "").strip()
    if not t:
        return "unknown"
    if t.startswith(("http://", "https://")):
        parsed = urlparse(t)
        scheme = (parsed.scheme or "http").lower()
        netloc = (parsed.netloc or "").lower()
        if netloc:
            return f"{scheme}://{netloc}"
    return t.rstrip("/")


def target_to_slug(target: str) -> str:
    """Convert a canonical target into a safe, deterministic filename slug."""
    canon = normalize_profile_target(target)
    stripped = re.sub(r"^https?://", "", canon, flags=re.IGNORECASE)
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", stripped).strip("-").lower()
    if not slug:
        slug = "target"
    if len(slug) > 64:
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()[:8]
        slug = f"{slug[:55]}-{digest}"
    return slug


def recommend_plan_for_profile(
    *,
    kind: str,
    open_ports: list[dict[str, Any]],
    tech_stack: list[str],
    endpoints: list[str],
    available_tools: set[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    """Build an optimal pen-test plan selecting relevant tools and secondary harnesses.

    Returns ``(plan_rows, selected_tools, selected_harnesses)``.
    """
    avail = {t.lower() for t in (available_tools or set())}

    def _pick(candidates: list[str]) -> list[str]:
        if not avail:
            return list(candidates)
        present = [c for c in candidates if c.lower() in avail]
        return present or candidates[:1]

    port_nums = {int(p.get("port", 0)) for p in open_ports if isinstance(p, dict)}
    stack_low = " ".join(tech_stack).lower()
    has_http = kind == "url" or bool(endpoints) or bool({80, 443, 8000, 8080, 8443, 3000, 5000} & port_nums)
    has_db = bool({3306, 5432, 6379, 27017, 1433} & port_nums) or any(
        db in stack_low for db in ("postgres", "mysql", "redis", "mongo")
    )
    has_smb = 445 in port_nums or 139 in port_nums or kind in ("host", "subnet")
    has_ai = any(k in stack_low for k in ("llm", "openai", "langchain", "rag", "ollama", "chat"))

    plan: list[dict[str, Any]] = []
    if kind in ("host", "subnet", "url"):
        plan.append(
            {
                "area": "Network, Ports & Transport",
                "layer": "network / tls",
                "tools": _pick(["nmap", "testssl", "arp-scan"]),
                "harnesses": [],
                "rationale": "Map all TCP/UDP services, banners, NSE vulnerabilities, and TLS cipher/protocol posture.",
            }
        )
    if has_http:
        plan.append(
            {
                "area": "Surface Exposure & Side-Door Portals (Tier-1)",
                "layer": "surface_exposure / side_door / api_exhaustion",
                "tools": _pick(["surface_intel", "side_door_probe", "api_exhaustion", "httpx"]),
                "harnesses": [],
                "rationale": "Mine CT logs, detect CDN origin bypass and exposed BaaS keys, sweep side-door panels, and verify API rate limits.",
            }
        )
        plan.append(
            {
                "area": "Web Recon, CVEs & Injection",
                "layer": "web_recon / web_cve / web_sqli",
                "tools": _pick(["http_probe", "nuclei", "ffuf", "arjun", "sqlmap", "dalfox"]),
                "harnesses": _pick(["shannon", "stride_gpt"]) if (not avail or avail & {"shannon", "stride_gpt"}) else [],
                "rationale": "Enumerate routes/parameters, run stack-matched CVE templates, and probe SQLi/XSS vectors.",
            }
        )
        plan.append(
            {
                "area": "Authenticated Logic Abuse & BOLA (Tier-2)",
                "layer": "auth_fuzz / web_probe",
                "tools": _pick(["auth_fuzz", "http_probe", "jwt_tool"]),
                "harnesses": [],
                "rationale": "Bootstrap dual identities, run GET-only BOLA differential oracle, test mass assignment with read-back, and check checkout/session logic.",
            }
        )
        plan.append(
            {
                "area": "Multi-Step Deep Exploitation",
                "layer": "deep_exploit",
                "tools": [],
                "harnesses": _pick(["strixctl", "shannon"]),
                "rationale": "Hand high-value leads and stalled web areas to detached multi-agent Strix Docker scans for PoC-backed chains.",
            }
        )
    if has_db:
        plan.append(
            {
                "area": "Database Exposure & Grants",
                "layer": "database",
                "tools": _pick(["db_client", "nmap"]),
                "harnesses": [],
                "rationale": "Verify direct database port access, authentication enforcement, and exposed banners.",
            }
        )
    if has_smb:
        plan.append(
            {
                "area": "LAN Shares & Remote Admin",
                "layer": "lan_shares / host_cve",
                "tools": _pick(["netexec", "smbmap", "trivy"]),
                "harnesses": _pick(["routersploit"]) if (kind in ("host", "subnet") and (not avail or "routersploit" in avail)) else [],
                "rationale": "Audit SMB signing, anonymous/guest shares, remote management planes, and host package CVEs.",
            }
        )
    if kind == "wifi":
        plan.append(
            {
                "area": "Wireless Security & VLAN Isolation",
                "layer": "wifi",
                "tools": _pick(["wifite2", "hcxdumptool", "aircrack-ng"]),
                "harnesses": [],
                "rationale": "Audit WPA2/WPA3/WPS/PMF posture and client isolation.",
            }
        )
    if kind == "account":
        plan.append(
            {
                "area": "Account & Recovery Email Posture",
                "layer": "account_takeover",
                "tools": _pick(["dns_email_audit", "local_browser_audit", "sherlock", "theharvester"]),
                "harnesses": _pick(["stride_gpt"]) if (not avail or "stride_gpt" in avail) else [],
                "rationale": "Audit SPF/DKIM/DMARC, local browser/session hygiene, and public account exposure.",
            }
        )
    if kind == "local_path":
        plan.append(
            {
                "area": "Source Code SAST, Secrets & Dependencies",
                "layer": "sast / secrets / host_cve",
                "tools": _pick(["semgrep", "gitleaks", "trivy"]),
                "harnesses": _pick(["vulnhuntr", "stride_gpt"]),
                "rationale": "Run static call-graph analysis, secret scanning, and dependency CVE checks.",
            }
        )
    if has_ai:
        plan.append(
            {
                "area": "Target LLM / AI Endpoint Security",
                "layer": "llm_target",
                "tools": [],
                "harnesses": _pick(["promptfoo", "garak"]),
                "rationale": "Evaluate target AI/LLM endpoints for prompt injection, jailbreaks, and data leakage.",
            }
        )

    selected_tools = sorted({t for row in plan for t in row.get("tools", []) if t})
    selected_harnesses = sorted({h for row in plan for h in row.get("harnesses", []) if h})
    return plan, selected_tools, selected_harnesses


class ProfileLibrary:
    """Manages permanent per-target Markdown profiles synced to a private GitHub repo."""

    def __init__(
        self,
        profiles_dir: Path | str,
        *,
        repo_dir: Path | str | None = None,
        repo_url: str = "",
        auto_sync: bool = False,
        event_logger: Any | None = None,
    ) -> None:
        self.repo_dir = Path(repo_dir).expanduser() if repo_dir is not None else None
        self.repo_url = repo_url.strip()
        self.auto_sync = bool(auto_sync)
        self.event_logger = event_logger
        self._git_lock = threading.Lock()
        self._last_sync_at: str = ""
        self._last_sync_status: str = "idle"
        self._last_sync_error: str = ""

        # If a repo_dir is provided, store profiles inside <repo_dir>/profiles
        if self.repo_dir is not None:
            self._ensure_repo_checkout()
            self.dir = self.repo_dir / "profiles"
        else:
            self.dir = Path(profiles_dir).expanduser()
        self.dir.mkdir(parents=True, exist_ok=True)

    def _run_git(self, args: list[str], *, cwd: Path | None = None, timeout_s: float = 20.0) -> tuple[int, str, str]:
        target_cwd = cwd or self.repo_dir
        if target_cwd is None:
            return 1, "", "no repo_dir configured"
        try:
            proc = subprocess.run(
                ["git", *args],
                cwd=str(target_cwd),
                capture_output=True,
                text=True,
                timeout=timeout_s,
                check=False,
            )
            return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
        except Exception as exc:
            return 1, "", str(exc)

    def _ensure_repo_checkout(self) -> None:
        """Clone the private profiles repo if missing, or ensure the local directory exists."""
        if self.repo_dir is None:
            return
        if (self.repo_dir / ".git").exists():
            return
        if self.repo_url and self.auto_sync and not self.repo_dir.exists():
            self.repo_dir.parent.mkdir(parents=True, exist_ok=True)
            rc, _out, err = self._run_git(
                ["clone", self.repo_url, str(self.repo_dir)],
                cwd=self.repo_dir.parent,
                timeout_s=30.0,
            )
            if rc != 0:
                self._last_sync_status = "clone_failed"
                self._last_sync_error = err[:240]
        self.repo_dir.mkdir(parents=True, exist_ok=True)

    def get_repo_status(self) -> dict[str, Any]:
        is_git = bool(self.repo_dir and (self.repo_dir / ".git").exists())
        remote_url = self.repo_url
        if is_git and not remote_url:
            rc, out, _ = self._run_git(["remote", "get-url", "origin"])
            if rc == 0 and out:
                remote_url = out
        return {
            "repo_dir": str(self.repo_dir) if self.repo_dir else str(self.dir),
            "repo_url": remote_url,
            "git_enabled": is_git,
            "auto_sync": self.auto_sync,
            "last_sync_at": self._last_sync_at,
            "last_sync_status": self._last_sync_status,
            "last_sync_error": self._last_sync_error,
        }

    def pull_from_remote(self) -> dict[str, Any]:
        """Pull latest profile updates from the private GitHub repository."""
        if not self.repo_dir or not (self.repo_dir / ".git").exists():
            return {"ok": False, "status": "not_a_git_repo", **self.get_repo_status()}
        with self._git_lock:
            rc, out, err = self._run_git(["pull", "--rebase", "origin", "main"], timeout_s=25.0)
            self._last_sync_at = _utc_now()
            if rc == 0:
                self._last_sync_status = "pulled"
                self._last_sync_error = ""
                return {"ok": True, "output": out, **self.get_repo_status()}
            self._last_sync_status = "pull_failed"
            self._last_sync_error = (err or out)[:240]
            return {"ok": False, "error": self._last_sync_error, **self.get_repo_status()}

    def _last_remote_commit_date(self) -> str:
        """Return YYYY-MM-DD (UTC) of the latest automated vault sync commit pushed to origin/main."""
        rc, out, _ = self._run_git(["log", "-1", "--grep=^vault(", "--format=%cs", "origin/main"])
        if rc == 0 and out.strip():
            return out.strip()[:10]
        rc2, out2, _ = self._run_git(["log", "-1", "--grep=^vault(", "--format=%cs", "HEAD"])
        if rc2 == 0 and out2.strip():
            return out2.strip()[:10]
        return ""

    def sync_to_remote(
        self,
        slug: str = "",
        reason: str = "update profile",
        *,
        force: bool = False,
    ) -> dict[str, Any]:
        """Batch vault changes into at most ONE daily commit & push to origin/main.

        Local files in ``profiles/``, ``bounties/``, and ``reports/`` are always written
        immediately so the UI reflects the latest data in real time. Unless ``force=True``
        is passed, git commit + push is performed at most once per calendar day (UTC) in
        a single consolidated commit.
        """
        if not self.repo_dir or not (self.repo_dir / ".git").exists():
            return {"ok": False, "status": "not_a_git_repo", **self.get_repo_status()}
        with self._git_lock:
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            if not force:
                last_date = self._last_remote_commit_date()
                if last_date == today:
                    self._last_sync_status = "deferred_daily_sync"
                    self._last_sync_error = ""
                    return {
                        "ok": True,
                        "status": "deferred_daily_sync",
                        "message": f"Local vault updated; remote already synced today ({today}). Next automatic push is tomorrow.",
                        **self.get_repo_status(),
                    }

            add_paths = [f"{d}/" for d in ("profiles", "bounties", "reports") if (self.repo_dir / d).exists()]
            if not add_paths:
                return {"ok": False, "status": "nothing_to_stage", **self.get_repo_status()}
            rc_add, _, err_add = self._run_git(["add", *add_paths])
            if rc_add != 0:
                self._last_sync_status = "add_failed"
                self._last_sync_error = err_add[:240]
                return {"ok": False, "error": self._last_sync_error, **self.get_repo_status()}

            # Check if there is anything staged to commit
            rc_diff, _, _ = self._run_git(["diff", "--cached", "--quiet"])
            if rc_diff != 0:
                msg = (
                    f"vault({today}): daily sync ({reason[:60]})"
                    if not force
                    else f"vault({slug or today}): {reason[:72]}"
                )
                rc_commit, out_c, err_c = self._run_git(["commit", "-m", msg])
                if rc_commit != 0:
                    self._last_sync_status = "commit_failed"
                    self._last_sync_error = (err_c or out_c)[:240]
                    return {"ok": False, "error": self._last_sync_error, **self.get_repo_status()}

            rc_push, out_p, err_p = self._run_git(["push", "origin", "main"], timeout_s=25.0)
            self._last_sync_at = _utc_now()
            if rc_push == 0:
                self._last_sync_status = "synced"
                self._last_sync_error = ""
                return {"ok": True, "output": out_p, **self.get_repo_status()}
            self._last_sync_status = "push_failed"
            self._last_sync_error = (err_p or out_p)[:240]
            return {"ok": False, "error": self._last_sync_error, **self.get_repo_status()}

    def _paths(self, file_stem: str) -> tuple[Path, Path]:
        safe = re.sub(r"[^a-zA-Z0-9._\-]", "-", file_stem).strip("-") or "target"
        return self.dir / f"{safe}.md", self.dir / f"{safe}.meta.json"

    def _file_stem_for(self, profile_id: str, slug: str) -> str:
        pid = (profile_id or "").strip().upper()
        if pid and not slug.upper().startswith(pid + "-"):
            return f"{pid}-{slug}"
        return slug

    def _next_profile_id(self, bounty_id: str = "") -> str:
        bid = bounty_id.strip().upper()
        max_n = 0
        for mp in self.dir.glob("*.meta.json"):
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                pid = str(m.get("profile_id") or "").upper()
            except Exception:
                continue
            if bid:
                match = re.match(rf"^{re.escape(bid)}-APP-(\d+)$", pid)
            else:
                match = re.match(r"^APP-(\d+)$", pid)
            if match:
                max_n = max(max_n, int(match.group(1)))
        if bid:
            return f"{bid}-APP-{max_n + 1:02d}"
        return f"APP-{max_n + 1:04d}"

    def _find_meta_file(self, identifier: str) -> tuple[Path | None, dict[str, Any] | None]:
        """Locate a profile by profile_id (BP-0001-APP-01 / APP-0001), slug, file stem, or target."""
        key = (identifier or "").strip()
        if not key:
            return None, None
        key_up = key.upper()
        key_low = key.lower()
        norm_target = normalize_profile_target(key)
        target_slug = target_to_slug(norm_target)

        # Direct stem match first
        _, direct = self._paths(key)
        if direct.exists():
            try:
                raw = json.loads(direct.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    return direct, raw
            except Exception:
                pass

        for mp in sorted(self.dir.glob("*.meta.json")):
            try:
                raw = json.loads(mp.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    continue
            except Exception:
                continue
            pid = str(raw.get("profile_id") or "").upper()
            slug = str(raw.get("slug") or "").lower()
            tgt = str(raw.get("target") or "")
            stem = mp.stem.replace(".meta", "").lower()
            if (
                (pid and pid == key_up)
                or slug == key_low
                or stem == key_low
                or slug == target_slug
                or normalize_profile_target(tgt) == norm_target
            ):
                return mp, raw
        return None, None

    def _load_meta(self, identifier: str) -> dict[str, Any] | None:
        _, raw = self._find_meta_file(identifier)
        return raw

    def _save_profile(
        self,
        meta: dict[str, Any],
        *,
        sync_reason: str = "update profile",
        sync_remote: bool = True,
    ) -> dict[str, Any]:
        slug = str(meta["slug"])
        bounty_id = str(meta.get("bounty_id") or "").strip().upper()
        if not meta.get("profile_id"):
            meta["profile_id"] = self._next_profile_id(bounty_id)
        profile_id = str(meta["profile_id"]).upper()
        meta["profile_id"] = profile_id
        meta["bounty_id"] = bounty_id

        stem = self._file_stem_for(profile_id, slug)
        md_path, meta_path = self._paths(stem)
        # If migrating from an older filename (e.g. standalone -> BP-linked), clean up old path
        old_md = Path(str(meta.get("md_path") or "")) if meta.get("md_path") else None
        if old_md and old_md.exists() and old_md.resolve() != md_path.resolve():
            old_meta = old_md.with_suffix(".meta.json")
            try:
                old_md.unlink(missing_ok=True)
                old_meta.unlink(missing_ok=True)
            except OSError:
                pass

        meta["file_stem"] = stem
        meta["last_updated"] = _utc_now()
        meta["md_path"] = str(md_path)
        md_text = self.render_markdown(meta)
        md_path.write_text(md_text, encoding="utf-8")
        meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        if sync_remote and self.auto_sync and self.repo_dir and (self.repo_dir / ".git").exists():
            # Non-blocking background sync so tool loops never stall on network latency
            threading.Thread(
                target=self.sync_to_remote,
                args=(profile_id, sync_reason),
                daemon=True,
            ).start()
        return {**meta, "markdown": md_text}

    def commit_session_profile(
        self,
        target: str,
        *,
        reason: str = "end of assessment session",
    ) -> dict[str, Any]:
        """Commit & push accumulated profile updates ONCE at the end of a session."""
        if not (self.auto_sync and self.repo_dir and (self.repo_dir / ".git").exists()):
            return {"ok": False, "last_sync_status": "local_only"}
        meta = self._load_meta(target) or self._load_meta(target_to_slug(normalize_profile_target(target)))
        ident = str((meta or {}).get("profile_id") or target_to_slug(normalize_profile_target(target)))
        return self.sync_to_remote(ident, reason)

    def _ensure_meta(self, target: str, *, kind: str = "host", bounty_id: str = "") -> dict[str, Any]:
        canon = normalize_profile_target(target)
        slug = target_to_slug(canon)
        bid = (bounty_id or "").strip().upper()
        existing = self._load_meta(slug)
        if existing is not None:
            if kind and existing.get("kind") in ("", "host") and kind != "host":
                existing["kind"] = kind
            if bid and not existing.get("bounty_id"):
                existing["bounty_id"] = bid
                # Upgrade standalone APP-XXXX to BP-XXXX-APP-NN so ID unambiguously matches the bounty program
                if not str(existing.get("profile_id") or "").startswith(f"{bid}-"):
                    existing["profile_id"] = self._next_profile_id(bid)
            elif not existing.get("profile_id"):
                existing["profile_id"] = self._next_profile_id(str(existing.get("bounty_id") or ""))
            return existing
        now = _utc_now()
        pid = self._next_profile_id(bid)
        return {
            "profile_id": pid,
            "bounty_id": bid,
            "slug": slug,
            "file_stem": self._file_stem_for(pid, slug),
            "target": canon,
            "kind": kind or "host",
            "created_at": now,
            "last_updated": now,
            "assessment_count": 0,
            "mission_ids": [],
            "narrative": "",
            "waf": "",
            "open_ports": [],
            "tech_stack": [],
            "auth_surfaces": [],
            "endpoints": [],
            "params": [],
            "recommended_plan": [],
            "selected_tools": [],
            "selected_harnesses": [],
            "tools_used": {},  # name -> {name, category, runs, last_used, last_summary}
            "findings": [],
            "signals": [],
            "operator_instructions": [],
            "notes": [],
            "increment_log": [],
        }

    def upsert_initial_profile(
        self,
        target: str,
        *,
        kind: str,
        mission_id: str,
        profile_dict: dict[str, Any],
        tools_used: list[dict[str, Any]] | None = None,
        available_tools: set[str] | None = None,
        operator_attachments: list[dict[str, Any]] | None = None,
        operator_notes: str = "",
        bounty_id: str = "",
    ) -> dict[str, Any]:
        """Create or update the permanent `.md` profile from a Phase-0 assessment."""
        meta = self._ensure_meta(target, kind=kind, bounty_id=bounty_id)
        meta["assessment_count"] = int(meta.get("assessment_count", 0)) + 1
        if mission_id and mission_id not in meta["mission_ids"]:
            meta["mission_ids"].append(mission_id)

        # Merge ports
        ports_by_key = {
            (int(p.get("port", 0)), str(p.get("proto", "tcp"))): dict(p)
            for p in meta.get("open_ports", [])
            if isinstance(p, dict)
        }
        for p in profile_dict.get("open_ports") or []:
            if not isinstance(p, dict):
                continue
            pnum = int(p.get("port", 0))
            if not pnum:
                continue
            key = (pnum, str(p.get("proto", "tcp")))
            prev = ports_by_key.get(key, {})
            ports_by_key[key] = {
                "port": pnum,
                "proto": str(p.get("proto") or prev.get("proto") or "tcp"),
                "service": str(p.get("service") or p.get("name") or prev.get("service") or ""),
                "version": str(p.get("version") or prev.get("version") or ""),
            }
        meta["open_ports"] = sorted(ports_by_key.values(), key=lambda x: (x["port"], x["proto"]))

        # Merge stack, endpoints, auth surfaces, waf, narrative, notes
        stack = set(meta.get("tech_stack") or [])
        for t in profile_dict.get("tech_stack") or profile_dict.get("technologies") or []:
            if t:
                stack.add(str(t))
        meta["tech_stack"] = sorted(stack)

        if profile_dict.get("waf"):
            meta["waf"] = str(profile_dict["waf"])

        eps = list(meta.get("endpoints") or [])
        for ep in profile_dict.get("endpoint_samples") or profile_dict.get("endpoints") or []:
            if ep and str(ep) not in eps:
                eps.append(str(ep))
        meta["endpoints"] = eps[:200]

        auths = list(meta.get("auth_surfaces") or [])
        for a in profile_dict.get("auth_surfaces") or []:
            if a and str(a) not in auths:
                auths.append(str(a))
        meta["auth_surfaces"] = auths[:100]

        if profile_dict.get("narrative"):
            meta["narrative"] = str(profile_dict["narrative"]).strip()

        notes = list(meta.get("notes") or [])
        for n in profile_dict.get("notes") or []:
            if n and str(n) not in notes:
                notes.append(str(n))
        meta["notes"] = notes[-50:]

        # Record tools used during Phase 0
        now = _utc_now()
        for tu in tools_used or []:
            tname = str(tu.get("tool") or tu.get("name") or "").strip()
            if not tname:
                continue
            self._touch_tool_used(
                meta,
                tool_name=tname,
                summary=str(tu.get("summary") or "Phase-0 profiling"),
                timestamp=now,
            )

        # Record operator-provided instruction files & notes
        self._merge_operator_context(
            meta,
            mission_id=mission_id,
            operator_attachments=operator_attachments,
            operator_notes=operator_notes,
            timestamp=now,
        )

        # Generate / refresh optimal pen-test plan + tool/secondary-harness selection
        plan, sel_tools, sel_harnesses = recommend_plan_for_profile(
            kind=str(meta["kind"]),
            open_ports=meta["open_ports"],
            tech_stack=meta["tech_stack"],
            endpoints=meta["endpoints"],
            available_tools=available_tools,
        )
        meta["recommended_plan"] = plan
        meta["selected_tools"] = sel_tools
        meta["selected_harnesses"] = sel_harnesses

        meta["increment_log"].append(
            {
                "timestamp": now,
                "mission_id": mission_id,
                "tool": ", ".join(sorted({str(t.get("tool") or t.get("name") or "") for t in (tools_used or []) if t.get("tool") or t.get("name")})) or "target_profiler",
                "summary": (
                    f"Initial assessment #{meta['assessment_count']}: {len(meta['open_ports'])} port(s), "
                    f"{len(meta['tech_stack'])} stack marker(s), {len(meta['endpoints'])} endpoint(s); "
                    f"selected {len(sel_tools)} tool(s) & {len(sel_harnesses)} secondary harness(es)."
                ),
            }
        )
        meta["increment_log"] = meta["increment_log"][-60:]
        return self._save_profile(meta, sync_reason="initial target profile", sync_remote=True)

    def record_increment(
        self,
        target: str,
        *,
        mission_id: str,
        tool_name: str,
        summary: str = "",
        ports: list[dict[str, Any]] | None = None,
        tech_stack: list[str] | None = None,
        endpoints: list[str] | None = None,
        params: list[str] | None = None,
        waf: str = "",
        verified_findings: list[dict[str, Any]] | None = None,
        candidate_findings: list[dict[str, Any]] | None = None,
        kind: str = "host",
        bounty_id: str = "",
        sync_remote: bool = False,
    ) -> dict[str, Any]:
        """Incrementally enrich the target's `.md` profile after a tool/harness run."""
        meta = self._ensure_meta(target, kind=kind, bounty_id=bounty_id)
        now = _utc_now()
        if mission_id and mission_id not in meta["mission_ids"]:
            meta["mission_ids"].append(mission_id)

        self._touch_tool_used(meta, tool_name=tool_name, summary=summary, timestamp=now)

        added_parts: list[str] = []

        # Merge ports
        if ports:
            ports_by_key = {
                (int(p.get("port", 0)), str(p.get("proto", "tcp"))): dict(p)
                for p in meta.get("open_ports", [])
                if isinstance(p, dict)
            }
            before = len(ports_by_key)
            for p in ports:
                if not isinstance(p, dict) or not int(p.get("port", 0)):
                    continue
                key = (int(p["port"]), str(p.get("proto", "tcp")))
                prev = ports_by_key.get(key, {})
                ports_by_key[key] = {
                    "port": key[0],
                    "proto": key[1],
                    "service": str(p.get("service") or p.get("name") or prev.get("service") or ""),
                    "version": str(p.get("version") or prev.get("version") or ""),
                }
            meta["open_ports"] = sorted(ports_by_key.values(), key=lambda x: (x["port"], x["proto"]))
            if len(ports_by_key) > before:
                added_parts.append(f"+{len(ports_by_key) - before} port(s)")

        # Merge tech stack
        if tech_stack:
            stack = set(meta.get("tech_stack") or [])
            before = len(stack)
            for t in tech_stack:
                if t:
                    stack.add(str(t))
            meta["tech_stack"] = sorted(stack)
            if len(stack) > before:
                added_parts.append(f"+{len(stack) - before} stack marker(s)")

        if waf and not meta.get("waf"):
            meta["waf"] = waf
            added_parts.append(f"WAF={waf}")

        # Merge endpoints & params
        if endpoints:
            eps = list(meta.get("endpoints") or [])
            before = len(eps)
            for ep in endpoints:
                if ep and str(ep) not in eps:
                    eps.append(str(ep))
            meta["endpoints"] = eps[:200]
            if len(eps) > before:
                added_parts.append(f"+{len(eps) - before} endpoint(s)")

        if params:
            ps = list(meta.get("params") or [])
            before = len(ps)
            for p in params:
                if p and str(p) not in ps:
                    ps.append(str(p))
            meta["params"] = ps[:150]
            if len(ps) > before:
                added_parts.append(f"+{len(ps) - before} param(s)")

        # Merge verified findings
        if verified_findings:
            existing_keys = {
                (f.get("title"), f.get("affected_asset"), f.get("verifier_type"))
                for f in meta.get("findings", [])
            }
            new_vf = 0
            for vf in verified_findings:
                key = (vf.get("title"), vf.get("affected_asset"), vf.get("verifier_type"))
                if key in existing_keys:
                    continue
                existing_keys.add(key)
                meta["findings"].append(
                    {
                        "tier": str(vf.get("tier", "TIER_B")),
                        "severity": str(vf.get("severity", "MEDIUM")),
                        "title": str(vf.get("title", "")),
                        "cve_cwe": str(vf.get("cve_cwe", "")),
                        "affected_asset": str(vf.get("affected_asset", target)),
                        "verifier_type": str(vf.get("verifier_type", "")),
                        "proof_summary": str(vf.get("proof_summary", ""))[:500],
                        "tool": tool_name,
                        "discovered_at": now,
                    }
                )
                new_vf += 1
            if new_vf:
                added_parts.append(f"+{new_vf} verified finding(s)")

        # Merge notable candidate signals
        if candidate_findings:
            sig_keys = {(s.get("title"), s.get("affected_asset")) for s in meta.get("signals", [])}
            new_sig = 0
            for cf in candidate_findings:
                key = (str(cf.get("title", "")), str(cf.get("affected_asset", target)))
                if not key[0] or key in sig_keys:
                    continue
                sig_keys.add(key)
                meta["signals"].append(
                    {
                        "title": key[0],
                        "severity": str(cf.get("severity", "INFO")).upper(),
                        "affected_asset": key[1],
                        "tool": tool_name,
                        "discovered_at": now,
                    }
                )
                new_sig += 1
            meta["signals"] = meta["signals"][-100:]
            if new_sig:
                added_parts.append(f"+{new_sig} signal(s)")

        if added_parts or verified_findings:
            meta["increment_log"].append(
                {
                    "timestamp": now,
                    "mission_id": mission_id,
                    "tool": tool_name,
                    "summary": ", ".join(added_parts) if added_parts else (summary[:160] or "Updated profile"),
                }
            )
            meta["increment_log"] = meta["increment_log"][-60:]

        return self._save_profile(meta, sync_reason=f"increment ({tool_name})", sync_remote=sync_remote)

    def add_operator_context(
        self,
        target: str,
        *,
        mission_id: str,
        operator_attachments: list[dict[str, Any]] | None = None,
        operator_notes: str = "",
        kind: str = "host",
        bounty_id: str = "",
        sync_remote: bool = False,
    ) -> dict[str, Any]:
        """Attach operator instructions / uploaded files directly onto a target's profile."""
        meta = self._ensure_meta(target, kind=kind, bounty_id=bounty_id)
        now = _utc_now()
        self._merge_operator_context(
            meta,
            mission_id=mission_id,
            operator_attachments=operator_attachments,
            operator_notes=operator_notes,
            timestamp=now,
        )
        return self._save_profile(meta, sync_reason="operator context", sync_remote=sync_remote)

    def apply_refined_plan(
        self,
        target: str,
        *,
        mission_id: str,
        plan_dict: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Persist the iteratively refined assessment plan & tooling selection onto the target profile."""
        norm = normalize_profile_target(target)
        slug = target_to_slug(norm)
        meta = self._load_meta(slug)
        if meta is None:
            return None
        now = _utc_now()
        selected_tools = [str(t) for t in (plan_dict.get("selected_tools") or []) if str(t).strip()]
        selected_harnesses = [str(h) for h in (plan_dict.get("selected_harnesses") or []) if str(h).strip()]
        if selected_tools:
            meta["selected_tools"] = selected_tools
        if selected_harnesses:
            meta["selected_harnesses"] = selected_harnesses
        plan_steps: list[dict[str, str]] = []
        for idx, item in enumerate(plan_dict.get("prioritized_layers") or [], 1):
            tools_s = ", ".join(item.get("tools") or [])
            harnesses_s = ", ".join(item.get("harnesses") or [])
            t_label = f"{tools_s}{(' + harnesses: ' + harnesses_s) if harnesses_s else ''}"
            plan_steps.append(
                {
                    "phase": f"P{idx} [{item.get('layer', 'area')}] (prio {int(round(float(item.get('priority', 80))))})",
                    "tools": t_label or "auto",
                    "goal": str(item.get("rationale") or "Assess target surface"),
                }
            )
        if plan_steps:
            meta["recommended_plan"] = plan_steps
        meta["refined_plan_rounds"] = int(plan_dict.get("rounds_completed") or 0)
        meta["last_updated"] = now
        meta.setdefault("update_log", []).append(
            {
                "timestamp": now,
                "mission_id": mission_id,
                "tool": "bounty_plan_refiner",
                "summary": (
                    f"Completed {plan_dict.get('rounds_completed', 3)}-round iterative plan refinement: "
                    f"{len(selected_tools)} tool(s), {len(selected_harnesses)} secondary harness(es), "
                    f"{len(plan_dict.get('excluded_layers') or [])} policy exclusion(s)."
                ),
            }
        )
        return self._save_profile(
            meta,
            sync_reason=f"refined plan ({plan_dict.get('rounds_completed', 3)} rounds)",
            sync_remote=False,
        )

    @staticmethod
    def _touch_tool_used(meta: dict[str, Any], *, tool_name: str, summary: str, timestamp: str) -> None:
        key = tool_name.strip().lower()
        if not key:
            return
        tools_map = meta.setdefault("tools_used", {})
        category = "secondary_harness" if key in SECONDARY_HARNESS_NAMES else "tool"
        entry = tools_map.get(key)
        if entry is None:
            tools_map[key] = {
                "name": tool_name.strip(),
                "category": category,
                "runs": 1,
                "last_used": timestamp,
                "last_summary": (summary or "")[:200],
            }
        else:
            entry["runs"] = int(entry.get("runs", 0)) + 1
            entry["last_used"] = timestamp
            if summary:
                entry["last_summary"] = summary[:200]

    @staticmethod
    def _merge_operator_context(
        meta: dict[str, Any],
        *,
        mission_id: str,
        operator_attachments: list[dict[str, Any]] | None,
        operator_notes: str,
        timestamp: str,
    ) -> None:
        items = meta.setdefault("operator_instructions", [])
        if operator_notes and operator_notes.strip():
            text = operator_notes.strip()
            if not any(i.get("full_content") == text for i in items):
                items.append(
                    {
                        "filename": "operator-note",
                        "content_excerpt": text[:600],
                        "full_content": text[:8000],
                        "added_at": timestamp,
                        "mission_id": mission_id,
                    }
                )
        for att in operator_attachments or []:
            fname = str(att.get("filename") or "instructions.txt").strip()
            content = str(att.get("content") or "").strip()
            if not content:
                continue
            items.append(
                {
                    "filename": fname,
                    "content_excerpt": content[:600],
                    "full_content": content[:16000],
                    "added_at": timestamp,
                    "mission_id": mission_id,
                }
            )
        meta["operator_instructions"] = items[-20:]

    def list_profiles(self) -> list[dict[str, Any]]:
        """Return summary metadata for all profiled applications, newest updated first."""
        out: list[dict[str, Any]] = []
        for meta_path in sorted(self.dir.glob("*.meta.json")):
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if not isinstance(meta, dict):
                    continue
            except Exception:
                continue
            tools_map = meta.get("tools_used") or {}
            harnesses_used = [v["name"] for v in tools_map.values() if v.get("category") == "secondary_harness"]
            tools_only = [v["name"] for v in tools_map.values() if v.get("category") != "secondary_harness"]
            out.append(
                {
                    "profile_id": meta.get("profile_id", ""),
                    "bounty_id": meta.get("bounty_id", ""),
                    "slug": meta.get("slug", meta_path.stem.replace(".meta", "")),
                    "file_stem": meta.get("file_stem", meta_path.stem.replace(".meta", "")),
                    "target": meta.get("target", ""),
                    "kind": meta.get("kind", "host"),
                    "created_at": meta.get("created_at", ""),
                    "last_updated": meta.get("last_updated", ""),
                    "assessment_count": int(meta.get("assessment_count", 0)),
                    "mission_ids": list(meta.get("mission_ids") or []),
                    "ports_count": len(meta.get("open_ports") or []),
                    "endpoints_count": len(meta.get("endpoints") or []),
                    "findings_count": len(meta.get("findings") or []),
                    "signals_count": len(meta.get("signals") or []),
                    "tech_stack": list(meta.get("tech_stack") or [])[:10],
                    "tools_used": sorted(tools_only),
                    "harnesses_used": sorted(harnesses_used),
                    "selected_tools": list(meta.get("selected_tools") or []),
                    "selected_harnesses": list(meta.get("selected_harnesses") or []),
                    "md_path": str(meta.get("md_path") or self._paths(meta_path.stem.replace(".meta", ""))[0]),
                }
            )
        out.sort(key=lambda x: str(x.get("last_updated", "")), reverse=True)
        return out

    def get_profiles_for_bounty(self, bounty_id: str) -> list[dict[str, Any]]:
        bid = (bounty_id or "").strip().upper()
        if not bid:
            return []
        return [p for p in self.list_profiles() if str(p.get("bounty_id") or "").upper() == bid]

    def get_profile(self, identifier: str) -> dict[str, Any] | None:
        meta_path, meta = self._find_meta_file(identifier)
        if meta is None or meta_path is None:
            return None
        md_path = meta_path.with_name(meta_path.name.replace(".meta.json", ".md"))
        md_text = md_path.read_text(encoding="utf-8") if md_path.exists() else self.render_markdown(meta)
        return {**meta, "markdown": md_text}

    def get_profile_by_target(self, target: str) -> dict[str, Any] | None:
        return self.get_profile(target)

    def build_planning_context(self, target: str, *, max_chars: int = 3200) -> str:
        """Compact profile + operator-instructions digest injected into HypothesisPlanner."""
        prof = self.get_profile_by_target(target)
        if prof is None:
            return ""
        parts = [
            f"PERSISTENT TARGET PROFILE ({prof['slug']}.md | last_updated={prof.get('last_updated')} | runs={prof.get('assessment_count')}):",
            f"- Target: {prof['target']} (kind={prof.get('kind')}, waf={prof.get('waf') or 'none'})",
            f"- Tech stack: {', '.join(prof.get('tech_stack') or []) or 'unknown'}",
            f"- Open ports: {', '.join(str(p.get('port')) + '/' + str(p.get('service', '')) for p in (prof.get('open_ports') or [])[:15]) or 'none'}",
            f"- Selected optimal tools: {', '.join(prof.get('selected_tools') or []) or 'none'}",
            f"- Selected secondary harnesses: {', '.join(prof.get('selected_harnesses') or []) or 'none'}",
            f"- Existing verified findings: {len(prof.get('findings') or [])}",
        ]
        if prof.get("operator_instructions"):
            parts.append("- Operator-supplied instructions / attached context:")
            for item in prof["operator_instructions"][-3:]:
                parts.append(f"  * [{item.get('filename')}]: {str(item.get('content_excerpt', ''))[:400]}")
        text = "\n".join(parts)
        return text[:max_chars]

    @staticmethod
    def render_markdown(meta: dict[str, Any]) -> str:
        """Render the complete, up-to-date Markdown document for a profiled application."""
        tools_map: dict[str, dict[str, Any]] = meta.get("tools_used") or {}
        all_used = sorted(tools_map.values(), key=lambda x: (x.get("category", "tool"), x.get("name", "")))
        used_names = [f"`{t['name']}`" for t in all_used]
        sel_tools = [f"`{t}`" for t in (meta.get("selected_tools") or [])]
        sel_harnesses = [f"`{h}`" for h in (meta.get("selected_harnesses") or [])]

        pid = str(meta.get("profile_id") or "").upper()
        bid = str(meta.get("bounty_id") or "").upper()
        title_prefix = f"[{pid}] " if pid else ""
        lines: list[str] = [
            f"# {title_prefix}Application Security Profile — {meta.get('target')}",
            "",
            f"- **Profile ID:** `{pid or 'unassigned'}`",
            f"- **Linked Bounty Program ID:** `{bid or 'none'}`",
            f"- **Last Updated:** `{meta.get('last_updated')}`",
            f"- **First Profiled:** `{meta.get('created_at')}`",
            f"- **Target Kind:** `{meta.get('kind')}`",
            f"- **Assessment Runs:** `{meta.get('assessment_count', 1)}` (`{', '.join(meta.get('mission_ids') or []) or 'chat'}`)",
            f"- **WAF / CDN:** `{meta.get('waf') or 'none detected'}`",
            f"- **Selected Optimal Tools:** {', '.join(sel_tools) or '_none_'}",
            f"- **Selected Secondary Harnesses:** {', '.join(sel_harnesses) or '_none_'}",
            f"- **Tools & Harnesses Used to Gather Data:** {', '.join(used_names) or '_none yet_'}",
            "",
            "---",
            "",
            "## Architecture & Tech Stack",
            "",
            str(meta.get("narrative") or "_Initial architecture profile pending._").strip(),
            "",
            f"**Detected Tech Stack:** {', '.join(f'`{t}`' for t in (meta.get('tech_stack') or [])) or '_none fingerprinted yet_'}",
            "",
        ]

        # Optimal Pen-Test Plan
        lines += ["## Optimal Pen-Test Plan & Tool / Harness Selection", ""]
        plan = meta.get("recommended_plan") or []
        if plan:
            lines.append("| Assessment Area | Layer | Selected Tools | Secondary Harnesses | Rationale |")
            lines.append("|---|---|---|---|---|")
            for row in plan:
                t_str = ", ".join(f"`{t}`" for t in (row.get("tools") or [])) or "—"
                h_str = ", ".join(f"`{h}`" for h in (row.get("harnesses") or [])) or "—"
                lines.append(
                    f"| {row.get('area', '')} | `{row.get('layer', '')}` | {t_str} | {h_str} | {row.get('rationale', '')} |"
                )
        else:
            lines.append("_Plan will be populated after Phase-0 profiling._")
        lines.append("")

        # Operator-attached instructions / context
        op_items = meta.get("operator_instructions") or []
        if op_items:
            lines += ["## Operator Instructions & Attached Context", ""]
            for item in op_items:
                lines.append(f"### `{item.get('filename', 'instructions')}` _(added {item.get('added_at', '')})_")
                lines.append("")
                lines.append("```text")
                lines.append(str(item.get("full_content") or item.get("content_excerpt") or "").strip()[:3000])
                lines.append("```")
                lines.append("")

        # Verified Findings
        findings = meta.get("findings") or []
        lines += [f"## Verified Findings ({len(findings)})", ""]
        if findings:
            lines.append("| Severity | Tier | Title | CWE/CVE | Asset | Tool | Discovered |")
            lines.append("|---|---|---|---|---|---|---|")
            for f in findings:
                lines.append(
                    f"| **{f.get('severity', '')}** | `{f.get('tier', '')}` | {f.get('title', '')} | "
                    f"`{f.get('cve_cwe', '')}` | `{f.get('affected_asset', '')}` | `{f.get('tool', '')}` | `{f.get('discovered_at', '')}` |"
                )
            lines.append("")
            for f in findings:
                if f.get("proof_summary"):
                    lines.append(f"- **{f.get('title')}**: {f.get('proof_summary')}")
        else:
            lines.append("_No verified Tier A / Tier B findings recorded yet._")
        lines.append("")

        # Observed Signals
        signals = meta.get("signals") or []
        if signals:
            lines += [f"## Observed Signals & Leads ({len(signals)})", ""]
            for s in signals[:25]:
                lines.append(
                    f"- **[{s.get('severity', 'INFO')}]** {s.get('title', '')} (`{s.get('affected_asset', '')}`) — via `{s.get('tool', '')}` at `{s.get('discovered_at', '')}`"
                )
            lines.append("")

        # Open Ports & Services
        ports = meta.get("open_ports") or []
        lines += [f"## Open Ports & Services ({len(ports)})", ""]
        if ports:
            lines.append("| Port | Proto | Service | Version |")
            lines.append("|---|---|---|---|")
            for p in ports:
                lines.append(
                    f"| {p.get('port')} | {p.get('proto', 'tcp')} | {p.get('service', '')} | {p.get('version', '')} |"
                )
        else:
            lines.append("_No open ports captured yet._")
        lines.append("")

        # Discovered Endpoints & Auth Surfaces
        eps = meta.get("endpoints") or []
        auths = meta.get("auth_surfaces") or []
        lines += [f"## Discovered Endpoints & Auth Surfaces ({len(eps)} endpoints)", ""]
        if auths:
            lines.append("**Auth / Admin / Account Surfaces:** " + ", ".join(f"`{a}`" for a in auths[:20]))
            lines.append("")
        if eps:
            for e in eps[:40]:
                lines.append(f"- `{e}`")
            if len(eps) > 40:
                lines.append(f"- _…and {len(eps) - 40} more endpoint(s)._")
        else:
            lines.append("_No endpoints discovered yet._")
        lines.append("")

        # Tools & Secondary Harnesses Used
        lines += ["## Tools & Secondary Harnesses Used", ""]
        if all_used:
            lines.append("| Name | Category | Runs | Last Used | Latest Summary |")
            lines.append("|---|---|---|---|---|")
            for t in all_used:
                cat_label = "Secondary Harness" if t.get("category") == "secondary_harness" else "Tool"
                summary_clean = str(t.get("last_summary", "")).replace("|", "\\|").replace("\n", " ")[:140]
                lines.append(
                    f"| `{t.get('name', '')}` | {cat_label} | {t.get('runs', 1)} | `{t.get('last_used', '')}` | {summary_clean} |"
                )
        else:
            lines.append("_No tools executed yet._")
        lines.append("")

        # Incremental Update History
        inc = meta.get("increment_log") or []
        if inc:
            lines += ["## Incremental Profile Updates", ""]
            for entry in reversed(inc[-15:]):
                lines.append(
                    f"- `{entry.get('timestamp', '')}` (`{entry.get('tool', '')}`, mission `{entry.get('mission_id', '')}`): {entry.get('summary', '')}"
                )
            lines.append("")

        return "\n".join(lines)
