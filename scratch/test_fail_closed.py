import sys
sys.path.insert(0, ".")
from unittest.mock import patch
from backend.fastapi_app import create_fastapi_app
from fastapi.testclient import TestClient
from backend.security import InMemoryRateLimiter, set_global_rate_limiter

app = create_fastapi_app()
client = TestClient(app, raise_server_exceptions=False)
set_global_rate_limiter(InMemoryRateLimiter(requests_per_window=1000, window_seconds=60))

with patch("backend.fastapi_app.FiveLayerPipeline.scan", side_effect=RuntimeError("Pipeline crash")):
    resp1 = client.post("/analyze", json={"text": "test prompt"})
    print("Crash /analyze status:", resp1.status_code, resp1.json())
    resp2 = client.post("/v2/analyze", json={"text": "test prompt"})
    print("Crash /v2/analyze status:", resp2.status_code, resp2.json())

client.close()

