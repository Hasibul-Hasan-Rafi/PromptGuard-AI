import sys, os
sys.path.insert(0, os.path.abspath("."))
import asyncio
import json
from backend.fastapi_app import create_fastapi_app

app = create_fastapi_app()

async def call_asgi(app, method, path, headers=None, body=None):
    headers_raw = [(b"host", b"testserver")]
    if headers:
        for k, v in headers.items():
            headers_raw.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    
    body_bytes = json.dumps(body).encode("utf-8") if isinstance(body, (dict, list)) else (body or b"")
    if body_bytes:
        headers_raw.append((b"content-type", b"application/json"))
        headers_raw.append((b"content-length", str(len(body_bytes)).encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "headers": headers_raw,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 80),
    }

    body_sent = False
    async def receive():
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    response_status = None
    response_headers = []
    response_body = []

    async def send(message):
        nonlocal response_status, response_headers, response_body
        if message["type"] == "http.response.start":
            response_status = message["status"]
            response_headers = message.get("headers", [])
        elif message["type"] == "http.response.body":
            response_body.append(message.get("body", b""))

    await app(scope, receive, send)
    
    full_body = b"".join(response_body)
    data = json.loads(full_body.decode("utf-8")) if full_body else {}
    return response_status, data

res_status, res_data = asyncio.run(call_asgi(app, "GET", "/health"))
print(f"/health status={res_status}, data={res_data}")

res_status, res_data = asyncio.run(call_asgi(app, "GET", "/api/soc/audit/verify"))
print(f"/api/soc/audit/verify status={res_status}, data={res_data}")
