"""Opt-in real Docker containment and guarded egress release checks."""
import json
import os
import time
import pytest
from harness.core.http_experiments import ExperimentError
from harness.tools.poc_sandbox import SandboxManager, SandboxSpec
from test_http_repeater import replay_service, fixture_target


def wait_run(manager, run, timeout=20):
    start = time.monotonic()
    while run['run_id'] in manager._active:
        if time.monotonic() - start > timeout:
            manager.cancel(run['run_id'])
            pytest.fail('Sandbox did not finish in time')
        time.sleep(0.05)
    return manager.service.store.get_poc_run(manager.service.mission_id, run['run_id'])


def test_disabled_sandbox_fails_closed(replay_service):
    service, tid, _ = replay_service
    manager = SandboxManager(service)
    with pytest.raises(ExperimentError, match='FEATURE_DISABLED'):
        manager.start(SandboxSpec(source='print(1)',traffic_ids=[tid]))


@pytest.mark.skipif(os.environ.get('RUN_TASK15_SANDBOX') != '1', reason='Set RUN_TASK15_SANDBOX=1 after building sandbox/Dockerfile')
def test_real_backend_containment_and_correlated_egress(replay_service):
    service, tid, seen = replay_service
    manager = SandboxManager(service, enabled=True)
    source = f'''
import os, socket, subprocess, json
from pathlib import Path
from poc_client import replay
assert os.getuid() == 65534
assert not Path('/home/mkoniu').exists()
assert not Path('/var/run/docker.sock').exists()
assert not Path('/source/../sessions.json').exists()
assert not Path('/sys/fs/cgroup/memory.max').read_text().strip() == 'max'
assert int(Path('/sys/fs/cgroup/pids.max').read_text().strip()) <= 32
for target in [('1.1.1.1', 80), ('127.0.0.1', 8787)]:
    try:
        socket.create_connection(target, timeout=0.1)
    except OSError:
        pass
    else:
        raise AssertionError('Network escape')
try:
    socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
except PermissionError:
    pass
else:
    raise AssertionError('Raw socket escape')
try:
    Path('/opt/escape').write_text('unsafe')
except OSError:
    pass
else:
    raise AssertionError('Read-only escape')
response = replay(traffic_id={tid}, auth_slot='anonymous')
assert response['status'] == 200
assert not response['finding_confirmed']
print('CONTAINMENT_AND_EGRESS_PASS')
'''
    run = manager.start(SandboxSpec(source=source,traffic_ids=[tid],timeout_s=15.0))
    result = wait_run(manager, run)
    assert result['status'] == 'FINISHED', result
    assert 'CONTAINMENT_AND_EGRESS_PASS' in result['stdout_tail']
    assert len(seen) == result['request_count'] == 1
    rid = result['requests_made'][0]
    replay = service.store.get_http_replay('m',rid)
    capture = service.store.get_captured_traffic('m',replay['capture_id'])
    assert capture['source'] == 'poc_sandbox' and capture['run_id'] == run['run_id']


@pytest.mark.skipif(os.environ.get('RUN_TASK15_SANDBOX') != '1', reason='Requires built Docker sandbox image')
def test_real_backend_cancel_and_attempt_limit(replay_service):
    service, tid, seen = replay_service
    manager = SandboxManager(service, enabled=True)
    run = manager.start(SandboxSpec(source='import time\ntime.sleep(50)',traffic_ids=[tid],timeout_s=10.0))
    time.sleep(0.5)
    assert manager.cancel(run['run_id'])
    result = wait_run(manager,run)
    assert result['status'] == 'TERMINATED'
    assert result['termination_reason'] == 'CANCELLED'
    run = manager.start(SandboxSpec(source=f'''from poc_client import replay
for _ in range(5):
    try: replay(traffic_id={tid})
    except RuntimeError: pass
''', traffic_ids=[tid], max_requests=1))
    result = wait_run(manager,run)
    assert len(seen) == result['request_count'] == 1
    assert result['blocked_attempts'][-1]['error_kind'] == 'BUDGET_EXHAUSTED'
