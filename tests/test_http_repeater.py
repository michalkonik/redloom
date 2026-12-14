"""TASK-15 tests: actual target counts and session separation, not status-only assertions."""
import json
import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from pydantic import ValidationError

from harness.core.http_experiments import ExperimentError, Overrides, ReplayManifest, comparison, render
from harness.core.memory import MissionStore
from harness.models import Allowlist
from harness.policy.audit import AuditLogger
from harness.policy.http_egress import RequestBroker
from harness.policy.scope_guard import ScopeGuard
from harness.tools.http_repeater import MAX_RESPONSE, ReplayService


@pytest.fixture
def fixture_target():
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass
        def do_GET(self):
            seen.append({'path': self.path, 'headers': dict(self.headers)})
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Set-Cookie', 'session=owner-secret')
            self.end_headers()
            self.wfile.write(json.dumps({'owner': 'A', 'path': self.path}).encode())
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f'http://127.0.0.1:{server.server_port}', seen
    server.shutdown()
    server.server_close()
    thread.join()


@pytest.fixture
def replay_service(tmp_path, fixture_target):
    url, seen = fixture_target
    store = MissionStore(tmp_path / 'mission')
    store.create_mission(mission_id='m', prompt='test', target=url)
    traffic_id = store.add_captured_traffic('m', method='GET', url=url+'/objects/1?a=1&a=2', request_headers={'Cookie':'[REDACTED]', 'Authorization':'[REDACTED]'})
    allowlist = Allowlist(mission_id='m', urls=[url], max_rps=1000)
    guard = ScopeGuard(allowlist, AuditLogger(tmp_path / 'audit.jsonl'))
    service = ReplayService(store, guard, program_key='test', enabled=True)
    yield service, traffic_id, seen
    service.close()


def test_cookie_isolation_and_persistence(replay_service):
    service, tid, seen = replay_service
    url = service.guard.allowlist.urls[0]
    (service.store.mission_dir/'sessions.json').write_text(json.dumps({'accounts': {
        'account_a': {'origin':url, 'cookies':{'session':'a-secret'}},
        'account_b': {'origin':url, 'cookies':{'session':'b-secret'}}}}))
    a = service.replay(ReplayManifest(traffic_id=tid, auth_slot='account_a'))
    b = service.replay(ReplayManifest(traffic_id=tid, auth_slot='account_b', baseline_replay_id=a['replay_id']))
    anon = service.replay(ReplayManifest(traffic_id=tid))
    assert seen[0]['headers']['Cookie'] == 'session=a-secret'
    assert seen[1]['headers']['Cookie'] == 'session=b-secret'
    assert 'Cookie' not in seen[2]['headers']
    assert 'Authorization' not in seen[2]['headers']
    assert b['comparison']['strict_equal'] is True
    assert len(service.store.list_http_replays('m')) == 3
    assert service.store.count_captured_traffic('m') == 4
    assert service.store.get_http_replay('other', a['replay_id']) is None
    assert service.store.get_captured_traffic('other', tid) is None
    assert service.store.get_captured_traffic('m', anon['capture_id'])['source'] == 'http_replay'
    for path in (service.store.mission_dir/'artifacts').rglob('*.json'):
        text = path.read_text()
        assert 'a-secret' not in text and 'b-secret' not in text
        assert path.stat().st_mode & 0o777 == 0o600


def test_query_override_keeps_duplicate_fields(replay_service):
    service, tid, seen = replay_service
    service.replay(ReplayManifest(traffic_id=tid, overrides=Overrides(path='/orders', query=[('z','1'),('z','2')], headers=[('X-Test','ok')])))
    assert seen[0]['path'] == '/orders?z=1&z=2'
    assert seen[0]['headers']['X-Test'] == 'ok'


@pytest.mark.parametrize('overrides,kind', [
    ({'path':'//outside'}, 'INVALID_REQUEST'),
    ({'headers':[('Host','outside')]}, 'UNSUPPORTED_FIDELITY'),
    ({'headers':[('X-Test','bad\r\nInjected: yes')]}, 'INVALID_REQUEST'),
    ({'headers':[('X-HTTP-Method-Override','POST')]}, 'WRITE_BLOCKED'),
    ({'method':'POST','body_text':'{}'}, 'WRITE_BLOCKED'),
    ({'path':'/a/../secret'}, 'UNSUPPORTED_FIDELITY'),
])
def test_blocked_zero_upstream(replay_service, overrides, kind):
    service, tid, seen = replay_service
    with pytest.raises(ExperimentError) as error:
        service.replay(ReplayManifest(traffic_id=tid, overrides=Overrides(**overrides)))
    assert error.value.kind == kind
    assert not seen


def test_cross_mission_and_missing_baseline_send_nothing(replay_service):
    service, tid, seen = replay_service
    for manifest in (ReplayManifest(traffic_id=999999), ReplayManifest(traffic_id=tid, baseline_replay_id='other')):
        with pytest.raises(ExperimentError): service.replay(manifest)
    assert not seen


def test_incomplete_body_requires_replacement():
    row = {'method':'POST','url':'https://example.test/x', 'request_body':'{"token":"[REDACTED]"}'}
    with pytest.raises(ExperimentError): render(row, ReplayManifest(traffic_id=1))
    method, url, headers, body = render(row, ReplayManifest(traffic_id=1, overrides=Overrides(body_json={'a':1})))
    assert body == b'{"a":1}'
    with pytest.raises(ValidationError): Overrides(body_text='x',body_json={})


def test_scope_port_boundary(replay_service):
    service, tid, seen = replay_service
    with pytest.raises(ExperimentError):
        service.policy.authorize('GET', 'http://127.0.0.1:1/', [], b'', False)
    assert not seen


def test_private_dns_block(replay_service, monkeypatch):
    service, _, _ = replay_service
    monkeypatch.setattr('socket.getaddrinfo', lambda *a, **k:[(0,0,0,'',('127.0.0.1',80))])
    with pytest.raises(ExperimentError): service.policy.addresses('https://public.test/')


def test_response_limit_and_secret_diff(replay_service):
    service, tid, _ = replay_service
    service._test_transport = httpx.MockTransport(lambda req: httpx.Response(200, stream=httpx.ByteStream(b'x'*(MAX_RESPONSE+1))))
    result = service.replay(ReplayManifest(traffic_id=tid))
    assert result['truncated'] and result['hash_scope'] == 'prefix'
    assert len(result['body']) <= MAX_RESPONSE
    a = {'body':'[REDACTED]','body_hash':'a','hash_scope':'complete'}
    b = {'body':'[REDACTED]','body_hash':'b','hash_scope':'complete'}
    assert comparison(a,b)['strict_equal'] is False
    assert not comparison(a,b)['finding_confirmed']


def test_redirect_not_followed(replay_service):
    service, tid, _ = replay_service
    calls = []
    def respond(req):
        calls.append(req)
        return httpx.Response(302, headers={'Location':'http://outside.test/'}, stream=httpx.ByteStream(b''))
    service._test_transport = httpx.MockTransport(respond)
    assert service.replay(ReplayManifest(traffic_id=tid))['status'] == 302
    assert len(calls) == 1


def test_strict_rate_shared_across_brokers(tmp_path):
    brokers = [RequestBroker(tmp_path/'budget.db', 'program', 25) for _ in range(3)]
    def send(b):
        b.acquire(time.monotonic()+3)
        return time.monotonic()
    with ThreadPoolExecutor(max_workers=3) as pool:
        times = sorted(pool.map(send, brokers))
    assert min(b-a for a,b in zip(times,times[1:])) >= 0.035


def test_migration_legacy_and_idempotent(tmp_path):
    store = MissionStore(tmp_path)
    store.create_mission(mission_id='m', prompt='x', target='https://test')
    n = store.add_captured_traffic('m',method='GET',url='https://test/')
    with store._connect() as conn:
        for name in ('source','run_id','replay_id','correlation_id','request_fidelity','response_hash','hash_scope'):
            if name == 'replay_id': conn.execute('DROP INDEX idx_traffic_replay')
            conn.execute(f'ALTER TABLE captured_traffic DROP COLUMN {name}')
    migrated = MissionStore(tmp_path)
    assert migrated.get_captured_traffic('m', n)['request_fidelity'] == 'legacy'
    assert MissionStore(tmp_path).get_captured_traffic('m', n)['source'] == 'proxy_capture'
