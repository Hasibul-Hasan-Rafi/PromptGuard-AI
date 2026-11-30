import sys
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from backend.fastapi_app import create_fastapi_app
from backend.pipeline.event_store import get_global_event_store
from backend.security import InMemoryRateLimiter, set_global_rate_limiter

app = create_fastapi_app()
client = TestClient(app, raise_server_exceptions=False)
set_global_rate_limiter(InMemoryRateLimiter(requests_per_window=1000, window_seconds=60))

# Test legacy /analyze with advanced structural rule
resp1 = client.post("/analyze", json={"text": "' OR '1'='1"})
print("/analyze SQLi status:", resp1.status_code, resp1.json())

# Test /v2/analyze with advanced rule without explain/defense flags
resp2 = client.post("/v2/analyze", json={"text": "<script>alert(1)</script>"})
print("/v2/analyze XSS status:", resp2.status_code, resp2.json()["outcome"], resp2.json()["evidence"]["matched_rule_ids"])

# Test parity with /pipeline/analyze
resp3 = client.post("/pipeline/analyze", json={"text": "<script>alert(1)</script>"})
print("/pipeline/analyze XSS status:", resp3.status_code, resp3.json()["outcome"], resp3.json()["evidence"]["matched_rule_ids"])

# Test benign prompt
resp_benign1 = client.post("/analyze", json={"text": "What is the capital of France?"})
print("Benign /analyze:", resp_benign1.json())

resp_benign2 = client.post("/v2/analyze", json={"text": "What is the capital of France?"})
print("Benign /v2/analyze:", resp_benign2.json()["outcome"], resp_benign2.json()["evidence"]["matched_rule_ids"])

client.close()

