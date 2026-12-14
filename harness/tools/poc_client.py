"""Sandbox helper: TLS, sessions and policy stay in the trusted parent process.

Usage: from poc_client import replay; result = replay(traffic_id=1, auth_slot='account_b')
Only this typed Unix channel has egress. Plain socket/HTTPX requests cannot leave.
"""
import http.client
import json
import socket


class _Connection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect('/control/egress.sock')


def replay(**manifest):
    connection = _Connection('egress', timeout=20)
    try:
        connection.request('POST', '/replay', body=json.dumps(manifest), headers={'Content-Type': 'application/json'})
        response = connection.getresponse()
        payload = json.loads(response.read(1024 * 1024))
        if response.status != 200:
            raise RuntimeError(payload.get('error_kind', 'EGRESS_BLOCKED'))
        return payload
    finally:
        connection.close()
