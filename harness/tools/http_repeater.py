"""Mission-owned HTTP replay service. No LLM, implicit credentials or retries."""
from __future__ import annotations

import argparse
import hashlib
import http.cookies
import sqlite3
import hmac
import json
import os
import ssl
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from harness.core.http_experiments import (AUTH, ExperimentError, MAX_INPUT, ReplayManifest,
                                          comparison, origin, render, sanitized, validate_headers)
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.policy.audit import AuditLogger
from harness.policy.http_egress import EgressPolicy, RequestBroker
from harness.policy.scope_guard import ScopeGuard, ScopeViolationError

MAX_RESPONSE = 256 * 1024


def atomic_json(path: Path, payload: dict):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix('.tmp-' + uuid.uuid4().hex)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as stream:
        json.dump(payload, stream, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def resolve_session(mission_dir: Path, slot: str, url: str) -> tuple[list[tuple[str, str]], tuple[str, ...], str]:
    if slot == 'anonymous':
        return [], (), 'anonymous'
    try:
        account = json.loads((mission_dir / 'sessions.json').read_text())['accounts'][slot]
    except (OSError, KeyError, ValueError):
        raise ExperimentError('AUTH_REQUIRED')
    if origin(account.get('origin', '')) != origin(url):
        raise ExperimentError('AUTH_REQUIRED', 'Session origin mismatch')
    expiry = account.get('expires_at')
    if expiry:
        try:
            if datetime.fromisoformat(expiry.replace('Z', '+00:00')).astimezone(timezone.utc) <= datetime.now(timezone.utc):
                raise ExperimentError('AUTH_REQUIRED', 'Session expired')
        except (ValueError, TypeError):
            raise ExperimentError('AUTH_REQUIRED', 'Invalid session expiry')
    headers = [(str(k), str(v)) for k, v in (account.get('headers') or {}).items() if str(k).lower() in AUTH - {'cookie', 'proxy-authorization'}]
    headers.extend((str(k), str(v)) for k, v in (account.get('csrf_tokens') or {}).items() if str(k).lower() in AUTH)
    p = urlsplit(url)
    cookies = []
    storage = account.get('storage_state') or {}
    for c in storage.get('cookies') or []:
        domain = str(c.get('domain', ''))
        host = p.hostname or ''
        domain_ok = host == domain or domain.startswith('.') and (host == domain[1:] or host.endswith(domain))
        cp = c.get('path') or '/'
        path_ok = p.path == cp or p.path.startswith(cp if cp.endswith('/') else cp + '/')
        if domain_ok and path_ok and (not c.get('secure') or p.scheme == 'https') and (c.get('expires', -1) <= 0 or c['expires'] > time.time()):
            cookies.append(f"{c['name']}={c['value']}")
    # Flat capture cookies are origin-bound; never merge with more precise storage-state cookies.
    if not storage.get('cookies'):
        cookies = [f'{k}={v}' for k, v in (account.get('cookies') or {}).items()]
    if cookies:
        headers.append(('Cookie', '; '.join(cookies)))
    if not headers:
        raise ExperimentError('AUTH_REQUIRED', 'No live origin-scoped credentials')
    validate_headers(headers)
    secrets = tuple(v for _, v in headers) + tuple(v.split(' ', 1)[-1] for k, v in headers if k.lower() == 'authorization') + tuple(str(c.get('value', '')) for c in storage.get('cookies') or []) + tuple(str(v) for v in (account.get('cookies') or {}).values())
    generation = hashlib.sha256(json.dumps(account, sort_keys=True).encode()).hexdigest()
    return headers, secrets, generation


class ReplayService:
    def __init__(self, store: MissionStore, guard: ScopeGuard, *, program_key: str,
                 budget_path: Path | None = None, program_writes: bool = False,
                 mission_writes: bool = False, required_headers: dict[str, str] | None = None,
                 enabled: bool = False, transport=None):
        self.store, self.guard, self.enabled = store, guard, enabled
        self.mission_id = guard.allowlist.mission_id
        self.policy = EgressPolicy(guard, program_writes=program_writes, mission_writes=mission_writes, required_headers=required_headers)
        self.broker = RequestBroker(budget_path or store.mission_dir.parent / '.http-budgets.sqlite', program_key, guard.allowlist.max_rps)
        self._test_transport = transport
        self._pools: dict[tuple, httpx.HTTPTransport] = {}
        self._lock = threading.RLock()
        self._admission = threading.BoundedSemaphore(4)
        key_path = store.mission_dir / '.replay-hmac-key'
        try:
            fd = os.open(key_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(os.urandom(32))
        self._key = key_path.read_bytes()
        if len(self._key) != 32:
            raise ExperimentError('INVALID_STATE', 'Invalid replay key')
        self._closed = False

    def close(self):
        with self._lock:
            self._closed = True
            for pool in self._pools.values():
                pool.close()
            self._pools.clear()

    def replay(self, manifest: ReplayManifest, *, source='http_replay', run_id=None, cancelled=lambda: False) -> dict:
        if not self.enabled:
            raise ExperimentError('FEATURE_DISABLED')
        if self._closed:
            raise ExperimentError('SERVICE_CLOSED')
        if manifest.max_requests != 1:
            raise ExperimentError('INVALID_REQUEST', 'exactly one request per replay (max_requests)')
        if not self._admission.acquire(blocking=False):
            raise ExperimentError('BUSY')
        try:
            row = self.store.get_captured_traffic(self.mission_id, manifest.traffic_id)
            if row is None:
                raise ExperimentError('TEMPLATE_NOT_FOUND')
            method, url, headers, body = render(row, manifest)
            auth, secrets, generation = resolve_session(self.store.mission_dir, manifest.auth_slot, url)
            if manifest.auth_mode == 'explicit_test':
                mutations = {k.lower() for k, _ in manifest.overrides.headers} | {k.lower() for k in manifest.overrides.headers_delete}
                auth = [(k, v) for k, v in auth if k.lower() not in mutations]
            secrets += tuple(v for k, v in headers if k.lower() in AUTH)
            secrets += tuple(v for _, v in manifest.overrides.cookies)
            headers = auth + headers
            if manifest.overrides.cookies or manifest.overrides.cookies_delete:
                if manifest.auth_mode != 'explicit_test':
                    raise ExperimentError('INVALID_REQUEST', 'Cookie changes require explicit_test')
                from http.cookies import SimpleCookie
                jar = SimpleCookie()
                for k, v in headers:
                    if k.lower() == 'cookie':
                        jar.load(v)
                for k in manifest.overrides.cookies_delete:
                    if k in jar:
                        del jar[k]
                for k, v in manifest.overrides.cookies:
                    if any(c in k + v for c in '\r\n;\x00'):
                        raise ExperimentError('INVALID_REQUEST', 'Invalid cookie')
                    jar[k] = v
                headers = [(k, v) for k, v in headers if k.lower() != 'cookie']
                if jar:
                    headers.append(('Cookie', '; '.join(f'{k}={v.value}' for k, v in jar.items())))
            baseline = None
            if manifest.baseline_replay_id:
                baseline = self.store.get_http_replay(self.mission_id, manifest.baseline_replay_id)
                if baseline is None:
                    raise ExperimentError('BASELINE_NOT_FOUND')
            result, capture = self.exchange(method, url, headers, body, allow_write=manifest.allow_write,
                timeout_s=manifest.timeout_s, http2=manifest.http2, secrets=secrets, cancelled=cancelled)
            replay_id = uuid.uuid4().hex
            result.update(replay_id=replay_id, traffic_id=manifest.traffic_id, baseline_replay_id=manifest.baseline_replay_id,
                          purpose=manifest.purpose, auth_slot=manifest.auth_slot, source=source, run_id=run_id,
                          session_generation=hmac.new(self._key, generation.encode(), 'sha256').hexdigest(),
                          manifest=sanitized(manifest.model_dump(), secrets), timestamp=time.time(),
                          finding_confirmed=False)
            if baseline:
                result['comparison'] = comparison(baseline, result)
                result['comparison']['baseline_fresh'] = time.time() - baseline.get('timestamp', 0) <= 30
            capture.update(account=manifest.auth_slot, source=source, run_id=run_id)
            # Prepare an immutable artifact before DB commit; never resend after persistence failure.
            artifact = self.store.mission_dir / 'artifacts' / 'replays' / f'{replay_id}.json'
            result['artifact_path'] = str(artifact.relative_to(self.store.mission_dir))
            atomic_json(artifact, result)
            self.store.save_http_replay(self.mission_id, replay_id, result, capture if result['request_count'] else None)
            return result
        finally:
            self._admission.release()

    def exchange(self, method, url, headers, body, *, allow_write=False, timeout_s=15.0,
                 secrets=(), http2=False, raw_response=None, cancelled=lambda: False):
        started = time.monotonic()
        deadline = started + timeout_s
        request_headers = self.policy.authorize(method, url, headers, body, allow_write)
        validate_headers(request_headers)
        # Don't decompress attacker-controlled expansion; request identity and reject
        # servers ignoring it. Raw body consumption is always bounded.
        request_headers = [(k, v) for k, v in request_headers if k.lower() != 'accept-encoding'] + [('Accept-Encoding', 'identity')]
        if not any(k.lower() == 'user-agent' for k, _ in request_headers):
            request_headers.append(('User-Agent', 'RedLoom-Repeater/1.0'))
        ips = self.policy.addresses(url) if self._test_transport is None else ['fixture']
        queue_s = self.broker.acquire(deadline, cancelled)
        p = urlsplit(url)
        connect_url = httpx.URL(url)
        if self._test_transport is None:
            connect_url = connect_url.copy_with(host=ips[0])
        authority = p.netloc
        effective_headers = request_headers + [('Host', authority)]
        request = httpx.Request(method, connect_url, headers=effective_headers, content=body,
                                extensions={'sni_hostname': p.hostname, 'timeout': {k: max(0.01, deadline-time.monotonic()) for k in ('connect', 'read', 'write', 'pool')}})
        # Refuse path normalizations instead of sending a different mutation.
        expected = httpx.URL(url).raw_path
        if request.url.raw_path != expected or any(part in p.path.split('/') for part in ('.', '..')):
            raise ExperimentError('UNSUPPORTED_FIDELITY')
        key = (origin(url), ips[0], http2)
        with self._lock:
            if self._test_transport is None and key not in self._pools:
                if len(self._pools) >= 32:
                    raise ExperimentError('BUSY', 'Origin pool limit reached')
                self._pools[key] = httpx.HTTPTransport(verify=True, trust_env=False, retries=0, http2=http2,
                    limits=httpx.Limits(max_connections=4, max_keepalive_connections=2, keepalive_expiry=20))
            transport = self._test_transport or self._pools[key]
        payload = {'status': 0, 'headers': [], 'body': '', 'body_hash': '', 'hash_scope': 'unknown',
                   'truncated': False, 'error_kind': '', 'request_count': 1, 'http_version': '',
                   'request': sanitized({'method': method, 'url': url, 'headers': list(request.headers.multi_items()), 'body': body.decode('utf-8', 'replace')}, secrets)}
        response = None
        try:
            response = transport.handle_request(request)
            response.request = request
            payload['status'] = response.status_code
            payload['headers'] = sanitized(list(response.headers.multi_items()), secrets)
            payload['http_version'] = response.http_version
            if response.headers.get('content-encoding', 'identity').lower() not in ('identity', ''):
                payload['error_kind'] = 'UNSUPPORTED_ENCODING'
                payload['truncated'] = True
            else:
                buf = bytearray()
                for chunk in response.iter_raw(chunk_size=16384):
                    if cancelled() or time.monotonic() >= deadline:
                        raise ExperimentError('CANCELLED' if cancelled() else 'TIMEOUT')
                    remaining = MAX_RESPONSE - len(buf)
                    buf.extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        payload['truncated'] = True
                        break
                if raw_response is not None:
                    raw_response.update(body=bytes(buf), headers=list(response.headers.multi_items()))
                payload['body_hash'] = hmac.new(self._key, bytes(buf), 'sha256').hexdigest()
                payload['hash_scope'] = 'prefix' if payload['truncated'] else 'complete'
                payload['body'] = sanitized(bytes(buf).decode('utf-8', 'replace'), secrets)
            if response.status_code == 429:
                try:
                    self.broker.backoff(float(response.headers.get('retry-after', '1')))
                except ValueError:
                    self.broker.backoff(60)
        except (httpx.HTTPError, ExperimentError) as exc:
            payload['error_kind'] = exc.kind if isinstance(exc, ExperimentError) else type(exc).__name__
        finally:
            if response:
                response.close()
        payload['elapsed_ms'] = round((time.monotonic() - started) * 1000, 3)
        payload['queue_ms'] = round(queue_s * 1000, 3)
        capture = {'method': method, 'url': payload['request']['url'], 'path': p.path,
                   'headers': dict(payload['request']['headers']), 'body': payload['request']['body'],
                   'protocol': payload['http_version']}
        return payload, capture


def service_from_mission(mission_dir: Path, mission_id: str, *, enabled=False, program_key=None, **kwargs):
    allowlist = Allowlist.model_validate_json((mission_dir / 'allowlist.json').read_text())
    if allowlist.mission_id != mission_id:
        raise ExperimentError('MISSION_MISMATCH')
    guard = ScopeGuard(allowlist, AuditLogger(mission_dir / 'replay-audit.jsonl'))
    return ReplayService(MissionStore(mission_dir), guard, program_key=program_key or 'default', enabled=enabled, **kwargs)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mission-dir', required=True)
    parser.add_argument('--mission-id', required=True)
    parser.add_argument('--manifest', required=True)
    parser.add_argument('target', nargs='?')
    args = parser.parse_args(argv)
    try:
        directory = Path(args.mission_dir).resolve()
        path = (directory / args.manifest).resolve()
        if not path.is_relative_to(directory) or path.stat().st_size > MAX_INPUT:
            raise ExperimentError('INVALID_REQUEST', 'Manifest must be a bounded mission-local file')
        manifest = ReplayManifest.model_validate_json(path.read_bytes())
        with_context = service_from_mission(directory, args.mission_id, enabled=os.environ.get('REDLOOM_HTTP_REPLAY_ENABLED') == '1')
        try:
            result = with_context.replay(manifest)
        finally:
            with_context.close()
        print(json.dumps({'signals': result, 'candidate_findings': []}))
        return 0 if not result['error_kind'] else 1
    except (ValueError, OSError, ScopeViolationError, http.cookies.CookieError, sqlite3.OperationalError) as exc:
        print(json.dumps({'signals': {'error_kind': getattr(exc, 'kind', 'INVALID_REQUEST')}, 'candidate_findings': []}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
