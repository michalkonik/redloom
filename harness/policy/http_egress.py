"""Authoritative, process-independent replay request accounting and destination policy."""
from __future__ import annotations

import ipaddress
import json
import math
import socket
import sqlite3
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from harness.core.http_experiments import ExperimentError, origin


class RequestBroker:
    """Strict non-burst scheduling shared across missions/processes by program key."""
    def __init__(self, path: Path, program_key: str, rps: float):
        if not math.isfinite(rps) or rps <= 0:
            raise ValueError('rps must be positive')
        self.path, self.key, self.interval = path, program_key, 1 / rps
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as conn:
            conn.execute('CREATE TABLE IF NOT EXISTS http_budget (program TEXT PRIMARY KEY, next_at REAL NOT NULL, cooldown REAL NOT NULL DEFAULT 0)')
        path.chmod(0o600)

    def acquire(self, deadline: float, cancelled=lambda: False) -> float:
        started = time.monotonic()
        while True:
            if cancelled():
                raise ExperimentError('CANCELLED')
            now = time.time()
            try:
                with sqlite3.connect(self.path, timeout=1) as conn:
                    conn.execute('BEGIN IMMEDIATE')
                    row = conn.execute('SELECT next_at, cooldown FROM http_budget WHERE program=?', (self.key,)).fetchone()
                    wait = max(0.0, max(row) - now) if row else 0.0
                    if wait <= 0:
                        conn.execute('INSERT INTO http_budget VALUES (?, ?, 0) ON CONFLICT(program) DO UPDATE SET next_at=excluded.next_at', (self.key, now + self.interval))
                        return time.monotonic() - started
            except sqlite3.OperationalError as exc:
                raise ExperimentError('INVALID_STATE', str(exc)) from exc
            if time.monotonic() + wait >= deadline:
                raise ExperimentError('BUDGET_EXHAUSTED')
            time.sleep(min(wait, 0.05))

    def backoff(self, seconds: float):
        try:
            with sqlite3.connect(self.path) as conn:
                conn.execute('UPDATE http_budget SET cooldown=MAX(cooldown, ?) WHERE program=?', (time.time() + min(max(seconds, 0), 3600), self.key))
        except sqlite3.OperationalError as exc:
            raise ExperimentError('INVALID_STATE', str(exc)) from exc


class EgressPolicy:
    def __init__(self, guard, *, program_writes: bool = False, mission_writes: bool = False,
                 required_headers: dict[str, str] | None = None):
        self.guard = guard
        self.program_writes, self.mission_writes = program_writes, mission_writes
        self.required_headers = required_headers or {}

    def authorize(self, method: str, url: str, headers: list[tuple[str, str]], body: bytes, allow_write: bool) -> list[tuple[str, str]]:
        p = urlsplit(url)
        exact_origin = origin(url)
        self.guard.authorize(tool='http_replay', target=url, apply_rate_limit=False)
        scope = self.guard.allowlist
        # URL-only policies retain exact scheme/port and path boundaries. ScopeGuard's
        # host check alone deliberately cannot express this stricter request policy.
        if scope.urls and not scope.hosts and not scope.domains and not scope.cidrs:
            matches = []
            for item in scope.urls:
                q = urlsplit(item)
                root = q.path.rstrip('/')
                matches.append(origin(item) == exact_origin and (p.path == root or p.path.startswith(root + '/') or not root))
            if not any(matches):
                raise ExperimentError('SCOPE_BLOCKED', 'URL origin/path not authorized')
        # Avoid normalization ambiguity at path policy boundaries.
        decoded = unquote(unquote(p.path))
        if '..' in decoded.split('/') or '\\' in decoded:
            raise ExperimentError('UNSUPPORTED_FIDELITY', 'Ambiguous path normalization')
        h = {k.lower(): v for k, v in headers}
        effective = h.get('x-http-method-override', h.get('x-method-override', method)).upper()
        query = parse_qs(p.query)
        effective = str(query.get('_method', [effective])[0]).upper()
        write = effective not in ('GET', 'HEAD', 'OPTIONS') or method not in ('GET', 'HEAD', 'OPTIONS')
        # Conservative GraphQL gate: unknown/persisted/multiple operations require write permission.
        if 'graphql' in p.path.lower() or 'query' in query:
            try:
                data = json.loads(body) if body else {'query': query.get('query', [''])[0]}
                operation = str(data.get('query') or '').strip()
                read = (operation.startswith('query ') or operation.startswith('{')) and not any(t in operation for t in ('mutation', 'subscription'))
                if not read or data.get('extensions'):
                    write = True
            except (ValueError, AttributeError):
                write = True
        if write and not (self.program_writes and self.mission_writes and allow_write and h.get('x-bh-allow-write') == '1' and self.guard.allowlist.allow_intrusive):
            raise ExperimentError('WRITE_BLOCKED', 'Program, mission, action and write marker must all permit writes')
        result = [(k, v) for k, v in headers if k.lower() != 'x-bh-allow-write']
        for k, v in self.required_headers.items():
            result = [(a, b) for a, b in result if a.lower() != k.lower()] + [(k, v)]
        return result

    def addresses(self, url: str) -> list[str]:
        p = urlsplit(url)
        addresses = sorted({item[4][0] for item in socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == 'https' else 80), type=socket.SOCK_STREAM)})
        explicit_private = any(origin(u) == origin(url) and _literal_private(urlsplit(u).hostname) for u in self.guard.allowlist.urls)
        if not addresses or any(not ipaddress.ip_address(a).is_global for a in addresses) and not explicit_private:
            raise ExperimentError('SCOPE_BLOCKED', 'Private/link-local DNS destinations require an explicit literal lab origin')
        return addresses


def _literal_private(host):
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return False
