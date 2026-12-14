"""No-network Docker sandbox with a run-bound, typed Unix egress channel.

The channel delegates to ReplayService; it is not an arbitrary TCP/CONNECT proxy.
No host environment, home, vault, repository or Docker socket enters the container.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socketserver
import subprocess
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from pydantic import Field

from harness.core.http_experiments import ExperimentError, MAX_INPUT, ReplayManifest, StrictModel, sanitized
from harness.tools.http_repeater import atomic_json, service_from_mission


class SandboxSpec(StrictModel):
    source: str = Field(max_length=65536)
    traffic_ids: list[int] = Field(min_length=1, max_length=20)
    auth_slots: list[str] = Field(default_factory=lambda: ['anonymous'], min_length=1, max_length=3)
    allow_write: bool = False
    timeout_s: float = Field(default=60.0, gt=0, le=60)
    max_requests: int = Field(default=20, ge=1, le=20)


class SandboxManager:
    def __init__(self, service, *, enabled=False, image='redloom-poc:task15'):
        self.service, self.enabled, self.image = service, enabled, image
        self._active: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def doctor(self):
        if not shutil.which('docker'):
            return {'ready': False, 'reason': 'Docker not installed'}
        try:
            security = subprocess.run(['docker', 'info', '--format', '{{json .SecurityOptions}}'], capture_output=True, timeout=5, check=True).stdout.decode()
            if 'seccomp' not in security or 'cgroupns' not in security:
                return {'ready': False, 'reason': 'Docker seccomp/cgroup namespace support required'}
            info = json.loads(subprocess.run(['docker', 'image', 'inspect', self.image], capture_output=True, timeout=5, check=True).stdout)[0]
            return {'ready': True, 'image_id': info['Id'], 'reason': 'Backend available; enable only after host integration tests'}
        except (OSError, ValueError, subprocess.SubprocessError):
            return {'ready': False, 'reason': 'Build sandbox/Dockerfile; verify local Docker access'}

    def start(self, spec: SandboxSpec):
        if not self.enabled or not self.service.enabled:
            raise ExperimentError('FEATURE_DISABLED')
        if set(spec.auth_slots) - {'anonymous', 'account_a', 'account_b'}:
            raise ExperimentError('INVALID_REQUEST', 'Unknown session slot')
        if any(self.service.store.get_captured_traffic(self.service.mission_id, n) is None for n in spec.traffic_ids):
            raise ExperimentError('TEMPLATE_NOT_FOUND')
        health = self.doctor()
        if not health['ready']:
            raise ExperimentError('SANDBOX_UNAVAILABLE', health['reason'])
        run_id = uuid.uuid4().hex
        cancel = threading.Event()
        with self._lock:
            if self._active:
                raise ExperimentError('BUSY', 'One sandbox per mission')
            self._active[run_id] = cancel
        result = {'run_id': run_id, 'status': 'QUEUED', 'code_digest': hashlib.sha256(spec.source.encode()).hexdigest(),
                  'image_id': health['image_id'], 'requests_made': [], 'blocked_attempts': [], 'request_count': 0,
                  'stdout_tail': '', 'stderr_tail': '', 'termination_reason': '', 'exit_code': None,
                  'limits': {'wall_s': spec.timeout_s, 'memory_mb': 512, 'tasks': 32, 'scratch_mb': 16, 'requests': spec.max_requests}}
        self.service.store.save_poc_run(self.service.mission_id, run_id, result)
        thread = threading.Thread(target=self._run, args=(run_id, spec, cancel, result), daemon=True)
        thread.start()
        return result.copy()

    def cancel(self, run_id):
        with self._lock:
            event = self._active.get(run_id)
        if event:
            event.set()
            return True
        return False

    def close(self):
        with self._lock:
            for event in self._active.values():
                event.set()

    def _run(self, run_id, spec, cancel, result):
        started = time.monotonic()
        deadline = started + spec.timeout_s
        service = self.service
        manager = self
        attempts = 0
        name = f'redloom-poc-{run_id}'
        proc = None
        server = None
        server_thread = None
        readers = []
        output = {'stdout': bytearray(), 'stderr': bytearray()}
        output_count = 0
        output_lock = threading.Lock()
        result['status'] = 'RUNNING'
        self.service.store.save_poc_run(service.mission_id, run_id, result)
        try:
            with tempfile.TemporaryDirectory(prefix='redloom-poc-') as temp:
                directory = Path(temp)
                source_dir = directory / 'source'
                control_dir = directory / 'control'
                source_dir.mkdir(mode=0o755)
                control_dir.mkdir(mode=0o755)
                (source_dir / 'poc.py').write_bytes(spec.source.encode())
                (source_dir / 'poc.py').chmod(0o444)

                class Handler(BaseHTTPRequestHandler):
                    def setup(self):
                        super().setup()
                        self.connection.settimeout(2)

                    def log_message(self, *_):
                        pass

                    def do_POST(self):
                        nonlocal attempts
                        attempts += 1
                        try:
                            if self.path != '/replay' or attempts > spec.max_requests:
                                cancel.set()
                                raise ExperimentError('BUDGET_EXHAUSTED')
                            if cancel.is_set() or time.monotonic() >= deadline:
                                raise ExperimentError('CANCELLED')
                            size = int(self.headers.get('Content-Length', '0'))
                            if size <= 0 or size > MAX_INPUT or self.headers.get('Transfer-Encoding'):
                                raise ExperimentError('INVALID_REQUEST')
                            manifest = ReplayManifest.model_validate_json(self.rfile.read(size))
                            if manifest.traffic_id not in spec.traffic_ids or manifest.auth_slot not in spec.auth_slots or manifest.allow_write and not spec.allow_write:
                                raise ExperimentError('SCOPE_BLOCKED')
                            manifest.timeout_s = min(manifest.timeout_s, max(0.01, deadline-time.monotonic()))
                            payload = service.replay(manifest, source='poc_sandbox', run_id=run_id, cancelled=cancel.is_set)
                            result['requests_made'].append(payload['replay_id'])
                            result['request_count'] += payload['request_count']
                            self.send_response(200)
                        except Exception as exc:
                            kind = getattr(exc, 'kind', 'INVALID_REQUEST')
                            result['blocked_attempts'].append({'sequence': attempts, 'error_kind': kind})
                            payload = {'error_kind': kind}
                            self.send_response(403)
                        service.store.save_poc_run(service.mission_id, run_id, result)
                        encoded = json.dumps(payload).encode()
                        self.send_header('Content-Type', 'application/json')
                        self.send_header('Content-Length', str(len(encoded)))
                        self.end_headers()
                        self.wfile.write(encoded)

                class Server(socketserver.UnixStreamServer):
                    def handle_error(self, *_):
                        pass  # No untrusted tracebacks/URLs in host logs.
                server = Server(str(control_dir / 'egress.sock'), Handler)
                (control_dir / 'egress.sock').chmod(0o666)
                server_thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True)
                server_thread.start()
                command = ['docker', 'run', '--rm', '--pull=never', '--name', name,
                           '--label', 'redloom.task=15', '--network=none', '--read-only', '--cap-drop=ALL',
                           '--security-opt=no-new-privileges:true', '--user=65534:65534', '--init',
                           '--memory=512m', '--memory-swap=512m', '--cpus=1', '--pids-limit=32',
                           '--ulimit=nofile=64:64', '--ulimit=core=0:0', '--log-driver=none',
                           '--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777',
                           '--tmpfs=/scratch:rw,noexec,nosuid,nodev,size=16m,mode=1777',
                           '--mount', f'type=bind,src={source_dir},dst=/source,readonly',
                           '--mount', f'type=bind,src={control_dir},dst=/control,readonly', result['image_id']]
                proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)

                def drain(stream, key):
                    nonlocal output_count
                    while True:
                        chunk = os.read(stream.fileno(), 4096)
                        if not chunk:
                            return
                        with output_lock:
                            output_count += len(chunk)
                            output[key].extend(chunk)
                            del output[key][:-65536]
                            if output_count > 1024 * 1024:
                                result['termination_reason'] = 'OUTPUT_LIMIT'
                                cancel.set()

                for key in output:
                    thread = threading.Thread(target=drain, args=(getattr(proc, key), key), daemon=True)
                    thread.start()
                    readers.append(thread)
                while proc.poll() is None:
                    if cancel.is_set() or time.monotonic() >= deadline:
                        result['termination_reason'] = result['termination_reason'] or ('CANCELLED' if cancel.is_set() else 'TIMEOUT')
                        subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=10)
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        break
                    time.sleep(0.05)
                proc.wait(timeout=5)
                result['exit_code'] = proc.returncode
                for thread in readers:
                    thread.join(timeout=3)
                result['status'] = 'FINISHED' if proc.returncode == 0 and not result['termination_reason'] else 'TERMINATED'
        except Exception as exc:
            result['status'] = 'FAILED'
            result['termination_reason'] = type(exc).__name__
        finally:
            # Always reap the entire named container, including detached descendants.
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=10)
            if server:
                server.shutdown()
                server.server_close()
            if server_thread:
                server_thread.join(timeout=3)
            for key, value in output.items():
                result[key + '_tail'] = sanitized(value.decode('utf-8', 'replace'))
            result['duration_ms'] = round((time.monotonic()-started)*1000, 3)
            atomic_json(service.store.mission_dir / 'artifacts' / 'poc' / f'{run_id}.json', result)
            service.store.save_poc_run(service.mission_id, run_id, result)
            with manager._lock:
                manager._active.pop(run_id, None)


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
            raise ExperimentError('INVALID_REQUEST')
        spec = SandboxSpec.model_validate_json(path.read_bytes())
        service = service_from_mission(directory, args.mission_id, enabled=os.environ.get('REDLOOM_HTTP_REPLAY_ENABLED') == '1')
        manager = SandboxManager(service, enabled=os.environ.get('REDLOOM_POC_SANDBOX_ENABLED') == '1')
        try:
            run = manager.start(spec)
            while run['run_id'] in manager._active:
                time.sleep(0.05)
            result = service.store.get_poc_run(service.mission_id, run['run_id'])
        finally:
            manager.close()
            service.close()
        print(json.dumps({'signals': result, 'candidate_findings': []}))
        return 0 if result['status'] == 'FINISHED' else 1
    except (ValueError, OSError) as exc:
        print(json.dumps({'signals': {'error_kind': getattr(exc, 'kind', 'INVALID_REQUEST')}, 'candidate_findings': []}))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
