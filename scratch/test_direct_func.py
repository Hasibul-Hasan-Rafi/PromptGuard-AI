import sys, os
sys.path.insert(0, os.path.abspath("."))
import asyncio
from starlette.requests import Request
from backend.fastapi_app import create_fastapi_app
from backend.pipeline.telemetry_db import TelemetryDatabase, reset_global_telemetry_db
import tempfile
from pathlib import Path

td = tempfile.TemporaryDirectory()
db_path = str(Path(td.name) / "direct.db")
reset_global_telemetry_db(db_path)

app = create_fastapi_app()

# Let's find the route handler for /api/soc/incidents
route_fn = None
for route in app.routes:
    if getattr(route, "path", None) == "/api/soc/incidents" and "POST" in getattr(route, "methods", set()):
        route_fn = route.endpoint
        break

print("Found route_fn:", route_fn)

async def test():
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/soc/incidents",
        "headers": [(b"content-type", b"application/json"), (b"content-length", b"64")],
        "client": ("127.0.0.1", 1234),
    }
    body = b'{"title":"Direct Test","summary":"In-process testing"}'
    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}
    
    req = Request(scope, receive)
    resp = await route_fn(req)
    print("Response status:", resp.status_code)
    print("Response body:", resp.body.decode("utf-8"))

asyncio.run(test())
td.cleanup()

