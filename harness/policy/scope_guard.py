"""Hard code-enforced scope guard, non-destructive policy, and rate limiter.

Every single tool invocation MUST pass ScopeGuard.authorize() before any binary,
container, or network request is executed.
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from harness.core.event_log import EventCategory, EventLogger
from harness.core.redaction import redact_cli_args
from harness.models import OFFENSIVE_MODE_POLICY, Allowlist
from harness.policy.audit import AuditLogger


# Third-party platforms that must NEVER be actively probed or brute-forced (ToS & lockout safety).
PROTECTED_THIRD_PARTY_DOMAINS: frozenset[str] = frozenset(
    {
        "facebook.com",
        "fb.com",
        "instagram.com",
        "whatsapp.com",
        "x.com",
        "twitter.com",
        "google.com",
        "gmail.com",
        "youtube.com",
        "microsoft.com",
        "live.com",
        "outlook.com",
        "apple.com",
        "icloud.com",
        "github.com",
        "linkedin.com",
        "tiktok.com",
        "reddit.com",
        "discord.com",
        "amazon.com",
    }
)

# Tools allowed for passive / local / DNS checks even when assessing a social account mission.
PASSIVE_ACCOUNT_TOOLS: frozenset[str] = frozenset(
    {
        "osquery",
        "local_browser_audit",
        "dns_email_audit",
        "breach_check",
        "theharvester",
        "sherlock",
        "stride_gpt",
        "semgrep",
        "gitleaks",
        "lynis",
        "trivy",
    }
)

# Destructive CLI patterns strictly forbidden across all missions.
DESTRUCTIVE_ARG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(^|\s)rm\s+-rf(\s|$)", re.IGNORECASE),
    re.compile(r"\bDROP\s+(TABLE|DATABASE|SCHEMA)\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\s+TABLE\b", re.IGNORECASE),
    re.compile(r"\bDELETE\s+FROM\b", re.IGNORECASE),
    re.compile(r"--os-pwn|--os-shell|--os-bof|--sql-shell", re.IGNORECASE),
    re.compile(r"--flood|--syn-flood|--udp-flood", re.IGNORECASE),
)

# Irreversible host-level patterns blocked even in the operator-authorized destructive stance.
IRREVERSIBLE_HOST_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bmkfs\b|\bdd\s+if=", re.IGNORECASE),
    re.compile(r"\bshutdown\b|\breboot\b|\bpoweroff\b", re.IGNORECASE),
    re.compile(r"format\s+[c-z]:", re.IGNORECASE),
    re.compile(r"(^|\s)rm\s+-rf(\s|$)", re.IGNORECASE),
)

WIFI_TOOLS: frozenset[str] = frozenset(
    {
        "hcxdumptool",
        "hcxtools",
        "wifite2",
        "wifite",
        "aircrack-ng",
        "reaver",
        "bully",
        "pskracker",
        "nmcli",
    }
)

LOCAL_ONLY_TOOLS: frozenset[str] = frozenset(
    {
        "semgrep",
        "gitleaks",
        "vulnhuntr",
        "whitebox_audit",
        "trivy",
        "lynis",
        "osquery",
        "binwalk",
        "emba",
        "hashcat",
        "john",
        "stride_gpt",
        "local_browser_audit",
        "dns_email_audit",
    }
)


class ScopeViolationError(PermissionError):
    """Raised whenever an action fails hard scope or safety validation."""


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str
    normalized_target: str


class TokenBucketRateLimiter:
    """Thread-safe per-key token bucket rate limiter."""

    def __init__(self, rate_per_sec: float = 5.0, burst: int = 5) -> None:
        self._rate = max(0.1, float(rate_per_sec))
        self._burst = max(1, int(burst))
        self._buckets: dict[str, tuple[float, float]] = {}
        self._key_rates: dict[str, float] = {}  # per-target overrides (stealth mode)
        self._lock = threading.Lock()

    def set_rate(self, rate_per_sec: float, key: str | None = None) -> None:
        """Set the default rate, or a per-target override when `key` is given.

        Per-target overrides keep stealth mode from throttling unrelated apps: a WAF on one
        host must not slow logins/probes against every other target down to stealth speed.
        """
        with self._lock:
            rate = max(0.1, float(rate_per_sec))
            if key is None:
                self._rate = rate
            else:
                self._key_rates[key] = rate

    def clear_key_rate(self, key: str) -> None:
        with self._lock:
            self._key_rates.pop(key, None)

    @property
    def rate(self) -> float:
        return self._rate

    def acquire(self, key: str, block: bool = True) -> bool:
        while True:
            with self._lock:
                rate = self._key_rates.get(key, self._rate)
                now = time.monotonic()
                tokens, last = self._buckets.get(key, (float(self._burst), now))
                elapsed = max(0.0, now - last)
                tokens = min(float(self._burst), tokens + elapsed * rate)
                if tokens >= 1.0:
                    self._buckets[key] = (tokens - 1.0, now)
                    return True
                wait_s = (1.0 - tokens) / rate
            if not block:
                return False
            time.sleep(min(wait_s, 1.0))


class ScopeGuard:
    """Hard code-enforced boundary for CIDRs, IPv4/IPv6, domains, URLs, SSIDs, and safety.

    The boundary never refuses an offensive tool on principle: it blocks only targets outside
    the operator's allowlist, unapproved destructive patterns, and third-party platforms the
    operator has not explicitly authorized for active probing (offensive_mode / overrides).
    """

    def __init__(
        self,
        allowlist: Allowlist,
        audit_logger: AuditLogger,
        event_logger: EventLogger | None = None,
    ) -> None:
        self.allowlist = allowlist
        self.audit = audit_logger
        self._event_logger = event_logger
        self.rate_limiter = TokenBucketRateLimiter(rate_per_sec=allowlist.max_rps)
        self._networks = self._parse_networks(allowlist.cidrs)
        self._allowed_ips = self._parse_ips(allowlist.hosts)
        self._excluded_ips = self._parse_ips(allowlist.excluded_hosts)
        self._excluded_hosts = {h.strip().lower() for h in allowlist.excluded_hosts if h.strip()}
        self._allowed_hosts = set()
        self._allowed_domains = set()
        for raw_h in allowlist.hosts:
            h = raw_h.strip().lower()
            if not h:
                continue
            if h.startswith("*."):
                dom = h[2:].lstrip(".").rstrip("/")
                if dom:
                    self._allowed_domains.add(dom)
            elif "://" in h:
                parsed_h = urlparse(h)
                if parsed_h.hostname:
                    self._allowed_hosts.add(parsed_h.hostname.lower())
            else:
                self._allowed_hosts.add(h)
        for raw_d in allowlist.domains:
            d = raw_d.strip().lower()
            if not d:
                continue
            if d.startswith("*."):
                d = d[2:]
            d = d.lstrip(".").rstrip("/")
            if d:
                self._allowed_domains.add(d)
        self._allowed_ssids = {s.strip() for s in allowlist.ssids if s.strip()}
        self._allowed_paths = [Path(p).expanduser().resolve() for p in allowlist.local_paths if p.strip()]
        self.allow_active_third_party = allowlist.effective_allow_active_third_party
        self.allow_destructive = allowlist.effective_allow_destructive

        # Also extract hostnames/IPs from allowlisted URLs so URL-only scopes work seamlessly
        for u in allowlist.urls:
            parsed = urlparse(u)
            if parsed.hostname:
                host = parsed.hostname.lower()
                self._allowed_hosts.add(host)
                try:
                    self._allowed_ips.add(ipaddress.ip_address(host))
                except ValueError:
                    pass

        self._validate_allowlist_policy()

    def _validate_allowlist_policy(self) -> None:
        if self.allowlist.offensive_mode not in OFFENSIVE_MODE_POLICY:
            raise ScopeViolationError(
                f"Unknown offensive_mode '{self.allowlist.offensive_mode}'. "
                f"Must be one of {sorted(OFFENSIVE_MODE_POLICY)}"
            )
        has_auth = len(self.allowlist.written_authorization_ref.strip()) >= 3
        # Destructive actions are the one stance the harness refuses without explicit paper trail:
        # operator approval must be recorded, never inferred from a mode name alone.
        if self.allow_destructive and not (self.allowlist.allow_destructive and has_auth):
            raise ScopeViolationError(
                "Destructive-capable stance requires explicit allow_destructive=true AND a "
                "recorded written_authorization_ref (offensive capability policy)"
            )
        if not self.allowlist.non_destructive_only and not self.allow_destructive:
            raise ScopeViolationError(
                "non_destructive_only=false requires allow_destructive=true and a recorded written_authorization_ref"
            )
        if self.allowlist.owner_type == "authorized_third_party":
            if not has_auth:
                raise ScopeViolationError(
                    "authorized_third_party scope requires a recorded written_authorization_ref"
                )
        # Active third-party platform probing is only honored with a recorded authorization too.
        if self.allow_active_third_party and not has_auth:
            self.allow_active_third_party = False
            if self._event_logger is not None:
                self._event_logger.warning(
                    EventCategory.SCOPE,
                    "OFFENSIVE_MODE_DEMOTED",
                    "active third-party probing demoted to passive: written_authorization_ref not recorded",
                    mission_id=self.allowlist.mission_id,
                    component="scope_guard",
                    details={"offensive_mode": self.allowlist.offensive_mode},
                    remediation_hint="Record the operator's written authorization ref in the allowlist to unlock active third-party probing.",
                )

    @staticmethod
    def _parse_networks(cidrs: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in cidrs:
            raw = raw.strip()
            if not raw:
                continue
            nets.append(ipaddress.ip_network(raw, strict=False))
        return nets

    @staticmethod
    def _parse_ips(items: list[str]) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        ips: set[ipaddress.IPv4Address | ipaddress.IPv6Address] = set()
        for raw in items:
            raw = raw.strip()
            if not raw:
                continue
            try:
                ips.add(ipaddress.ip_address(raw))
            except ValueError:
                continue
        return ips

    @staticmethod
    def _is_protected_third_party(host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        for domain in PROTECTED_THIRD_PARTY_DOMAINS:
            if h == domain or h.endswith("." + domain):
                return True
        return False

    @staticmethod
    def _extract_host(target: str) -> str:
        t = target.strip()
        if "://" in t:
            parsed = urlparse(t)
            return (parsed.hostname or "").lower()
        # Handle bracketed IPv6 like [::1]:8080
        if t.startswith("["):
            end = t.find("]")
            if end != -1:
                return t[1:end].lower()
        # Handle host:port for IPv4 or hostname (not bare IPv6 which has multiple colons)
        if t.count(":") == 1:
            host_part, port_part = t.rsplit(":", 1)
            if port_part.isdigit():
                return host_part.lower()
        return t.lower()

    def _check_destructive_args(self, args: list[str]) -> str | None:
        joined = " ".join(args)
        # Irreversible host damage is refused in every stance.
        for pat in IRREVERSIBLE_HOST_PATTERNS:
            if pat.search(joined):
                return f"Irreversible host pattern blocked in every stance: {pat.pattern}"
        for pat in DESTRUCTIVE_ARG_PATTERNS:
            if pat.search(joined):
                if self.allow_destructive:
                    # Operator-authorized destructive stance: offensive flags such as
                    # --os-shell/--os-pwn and targeted data statements are permitted.
                    return None
                return f"Destructive pattern blocked by non-destructive policy: {pat.pattern}"
        return None

    def _is_host_allowed(self, host: str) -> tuple[bool, str]:
        h = host.strip().lower().rstrip(".")
        if not h:
            return False, "Empty target host"

        # 1. Explicit exclusion always wins
        if h in self._excluded_hosts:
            return False, f"Target '{h}' is explicitly excluded"

        # 2. Check IP / CIDR
        try:
            ip_obj = ipaddress.ip_address(h)
            if ip_obj in self._excluded_ips:
                return False, f"IP '{ip_obj}' is explicitly excluded"
            if ip_obj in self._allowed_ips:
                return True, f"IP '{ip_obj}' matches allowlisted host"
            for net in self._networks:
                if ip_obj.version == net.version and ip_obj in net:
                    return True, f"IP '{ip_obj}' matches allowlisted CIDR {net}"
            return False, f"IP '{ip_obj}' is outside allowlisted hosts/CIDRs"
        except ValueError:
            pass

        # 3. Check CIDR target directly (e.g., nmap 192.168.1.0/24)
        if "/" in h:
            try:
                target_net = ipaddress.ip_network(h, strict=False)
                for net in self._networks:
                    if target_net.version == net.version and target_net.subnet_of(net):
                        return True, f"CIDR '{target_net}' is within allowlisted CIDR {net}"
                return False, f"CIDR '{target_net}' is not contained in any allowlisted CIDR"
            except ValueError:
                pass

        # 4. Exact host or domain / subdomain match
        if h in self._allowed_hosts:
            return True, f"Host '{h}' matches allowlisted host"
        for dom in self._allowed_domains:
            if h == dom or h.endswith("." + dom):
                return True, f"Host '{h}' matches allowlisted domain '{dom}'"
        return False, f"Host '{h}' is outside allowlisted hosts/domains"

    def _is_explicit_exclusion(self, host: str) -> bool:
        h = host.strip().lower().rstrip(".")
        return h in self._excluded_hosts

    def apply_stealth_rate(self, target: str, rate_per_sec: float) -> None:
        """Throttle only this target's host to `rate_per_sec`; other apps keep the default rate."""
        host = self._extract_host(target) or target
        self.rate_limiter.set_rate(rate_per_sec, key=host)

    def clear_stealth_rate(self, target: str) -> None:
        """Restore default pacing for a target once it stops answering WAF/rate-limited."""
        host = self._extract_host(target) or target
        self.rate_limiter.clear_key_rate(host)

    def _is_ssid_allowed(self, ssid: str) -> tuple[bool, str]:
        clean = ssid.strip()
        if not clean:
            return False, "Empty SSID"
        if clean in self._allowed_ssids:
            return True, f"SSID '{clean}' matches allowlist"
        return False, f"SSID '{clean}' is not in allowlisted SSIDs"

    def _is_local_path_allowed(self, target_path: str) -> tuple[bool, str]:
        resolved = Path(target_path).expanduser().resolve()
        for base in self._allowed_paths:
            if resolved == base or base in resolved.parents:
                return True, f"Local path '{resolved}' is within allowlisted path '{base}'"
        return False, f"Local path '{resolved}' is outside allowlisted local_paths"

    def check(
        self,
        *,
        tool: str,
        target: str,
        args: list[str] | None = None,
        target_kind: str = "auto",
        intrusive: bool = False,
    ) -> ScopeDecision:
        """Evaluate whether a tool invocation is authorized, logging every decision."""
        args_list = list(args or [])
        tool_low = tool.strip().lower()

        # 1. Check non-destructive policy first
        destructive_reason = self._check_destructive_args(args_list)
        if destructive_reason:
            self.audit.log(
                "scope_guard",
                "DENY",
                mission_id=self.allowlist.mission_id,
                tool=tool_low,
                target=target,
                reason=destructive_reason,
                details={"args": redact_cli_args(args_list)},
            )
            return ScopeDecision(False, destructive_reason, target)

        # 2. Check intrusive toggle in allowlist
        if intrusive and not self.allowlist.allow_intrusive:
            reason = f"Intrusive action blocked because allow_intrusive=false for tool '{tool_low}'"
            self.audit.log(
                "scope_guard",
                "DENY",
                mission_id=self.allowlist.mission_id,
                tool=tool_low,
                target=target,
                reason=reason,
            )
            return ScopeDecision(False, reason, target)

        # 3. Classify target kind
        kind = target_kind
        if kind == "auto":
            if tool_low in WIFI_TOOLS:
                kind = "ssid"
            elif tool_low in LOCAL_ONLY_TOOLS and (
                target.startswith("/") or target.startswith("~") or target.startswith(".")
            ):
                kind = "local_path"
            else:
                kind = "network"

        if kind == "ssid":
            ok, reason = self._is_ssid_allowed(target)
            norm = target.strip()
        elif kind == "local_path":
            ok, reason = self._is_local_path_allowed(target)
            norm = str(Path(target).expanduser().resolve())
        else:
            host = self._extract_host(target)
            norm = host
            if self._is_protected_third_party(host) and tool_low not in PASSIVE_ACCOUNT_TOOLS:
                if self.allow_active_third_party and not self._is_explicit_exclusion(host):
                    # Operator authorized active offensive assessment of this platform:
                    # the domain is allowlisted AND a written authorization ref is on file.
                    ok, reason = self._is_host_allowed(host)
                    if ok:
                        reason = f"Active third-party probing authorized by operator policy: {reason}"
                else:
                    ok = False
                    reason = (
                        f"Active probing of third-party platform '{host}' requires operator authorization "
                        "(offensive_mode=aggressive|full-spectrum + allowlisted target + written_authorization_ref); "
                        "otherwise use local endpoint/DNS/breach/posture checks only"
                    )
            else:
                ok, reason = self._is_host_allowed(host)

            # Also inspect args for embedded out-of-scope URLs or IPs. Values of payload/data
            # flags are test DATA (e.g. `--payload https://example.com` for an Open-Redirect or
            # SSRF marker), not destinations this tool will contact, so they don't trip scope.
            payload_value_flags = ("--payload", "--data", "--body", "--value", "--param", "--input", "--query", "--fuzz")
            if ok:
                prev_arg = ""
                for arg in args_list:
                    is_payload_value = prev_arg.lower().split("=")[0] in payload_value_flags
                    prev_arg = arg
                    if is_payload_value:
                        continue
                    if arg.startswith(("http://", "https://")):
                        arg_host = self._extract_host(arg)
                        if self._is_protected_third_party(arg_host) and tool_low not in PASSIVE_ACCOUNT_TOOLS:
                            if not (self.allow_active_third_party and self._is_host_allowed(arg_host)[0]):
                                ok = False
                                reason = (
                                    f"Argument URL targets third-party platform '{arg_host}' without active-probe authorization "
                                    "(needs offensive_mode + allowlisted domain + written authorization ref)"
                                )
                                break
                        else:
                            arg_ok, arg_reason = self._is_host_allowed(arg_host)
                            if not arg_ok:
                                ok = False
                                reason = f"Argument URL out of scope: {arg_reason}"
                                break

        decision_str = "ALLOW" if ok else "DENY"
        self.audit.log(
            "scope_guard",
            decision_str,
            mission_id=self.allowlist.mission_id,
            tool=tool_low,
            target=target,
            reason=reason,
            details={"normalized_target": norm, "target_kind": kind, "intrusive": intrusive, "args": redact_cli_args(args_list)},
        )
        if not ok and self._event_logger is not None:
            self._event_logger.warning(
                EventCategory.SCOPE,
                "SCOPE_VIOLATION",
                f"Blocked tool '{tool_low}' against '{target}': {reason}",
                mission_id=self.allowlist.mission_id,
                component="scope_guard",
                details={"tool": tool_low, "target": target, "normalized_target": norm, "reason": reason},
            )
        return ScopeDecision(ok, reason, norm)

    def authorize(
        self,
        *,
        tool: str,
        target: str,
        args: list[str] | None = None,
        target_kind: str = "auto",
        intrusive: bool = False,
        apply_rate_limit: bool = True,
    ) -> ScopeDecision:
        """Check scope and raise ScopeViolationError if denied; enforce rate limit when allowed."""
        decision = self.check(
            tool=tool,
            target=target,
            args=args,
            target_kind=target_kind,
            intrusive=intrusive,
        )
        if not decision.allowed:
            raise ScopeViolationError(decision.reason)
        if apply_rate_limit:
            self.rate_limiter.acquire(decision.normalized_target or tool, block=True)
        return decision
