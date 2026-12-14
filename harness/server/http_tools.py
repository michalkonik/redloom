"""Origin checks for new loopback mutation endpoints (including DNS rebinding)."""
from urllib.parse import urlsplit
from fastapi import HTTPException


def local_request(request):
    host = request.url.hostname
    if host not in ('127.0.0.1', 'localhost', '::1', 'testserver'):
        raise HTTPException(403, 'Loopback Host required')
    origin = request.headers.get('origin')
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme != request.url.scheme or parsed.netloc != request.url.netloc:
            raise HTTPException(403, 'Same origin required')
    elif request.headers.get('sec-fetch-site') in ('cross-site', 'same-site'):
        raise HTTPException(403, 'Same origin required')


def local_mutation(request):
    local_request(request)
    if not request.headers.get('content-type', '').lower().startswith('application/json'):
        raise HTTPException(415, 'application/json required')
