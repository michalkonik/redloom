"""TASK-14 bridge: all sends share TASK-15 policy, budgets and immutable evidence."""
from __future__ import annotations

import contextvars
import time
import uuid
from pathlib import Path

import httpx

from harness.core.http_experiments import ExperimentError, FORBIDDEN, sanitized
from harness.tools.http_repeater import atomic_json

CURRENT_SERVICE = contextvars.ContextVar('authz_replay_service', default=None)


class AuthzReplayTransport(httpx.BaseTransport):
    def __init__(self, service, allow_write=False):
        self.service, self.allow_write = service, allow_write

    def handle_request(self, request):
        headers = [(k,v) for k,v in request.headers.multi_items() if k.lower() not in FORBIDDEN]
        if self.allow_write:
            headers.append(('X-BH-Allow-Write','1'))
        # Authentication is already explicitly selected by the matrix. Never reinject
        # a slot after missing/invalid-auth mutations. Keep it private in this call.
        secrets = tuple(v for k,v in headers if k.lower() in ('authorization','cookie','x-api-key','x-csrf-token'))
        raw = {}
        try:
            result, capture = self.service.exchange(request.method, str(request.url), headers, request.read(),
                allow_write=self.allow_write, secrets=secrets, raw_response=raw)
        except (ExperimentError, ValueError, PermissionError) as exc:
            raise httpx.TransportError(getattr(exc, 'kind', 'POLICY_BLOCKED')) from exc
        rid = uuid.uuid4().hex
        result.update(replay_id=rid, source='autorize_engine', purpose='authorization_matrix',
                      timestamp=time.time(), traffic_id=None, baseline_replay_id=None,
                      finding_confirmed=False)
        capture.update(account='explicit_test',source='autorize_engine',run_id=None)
        artifact = self.service.store.mission_dir/'artifacts'/'replays'/f'{rid}.json'
        result['artifact_path'] = str(artifact.relative_to(self.service.store.mission_dir))
        atomic_json(artifact,result)
        self.service.store.save_http_replay(self.service.mission_id,rid,result,capture)
        if result['error_kind'] or result['truncated']:
            raise httpx.TransportError(result['error_kind'] or 'RESPONSE_INCOMPLETE')
        return httpx.Response(result['status'],headers=raw.get('headers', []),content=raw.get('body',b''),request=request)
