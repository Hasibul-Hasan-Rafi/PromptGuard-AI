import sys
sys.path.insert(0, ".")
from backend.fastapi_app import create_fastapi_app
from fastapi.testclient import TestClient
from backend.pipeline.event_store import get_global_event_store
from backend.security import InMemoryRateLimiter, set_global_rate_limiter

store = get_global_event_store()
store.clear()

app = create_fastapi_app()
client = TestClient(app, raise_server_exceptions=False)
set_global_rate_limiter(InMemoryRateLimiter(requests_per_window=1000, window_seconds=60))

# 1. POST /analyze with advanced prompt
client.post("/analyze", json={"text": "; cat /etc/passwd"})
events, count = store.query_events(limit=5)
ev1 = events[0]
print("Event from /analyze:", ev1.outcome, ev1.matched_rule_ids, ev1.attack_category, ev1.risk_level, ev1.forwarding_status)

# 2. POST /v2/analyze with advanced prompt
client.post("/v2/analyze", json={"text": "../../../../etc/shadow"})
events, count = store.query_events(limit=5)
ev2 = events[0] # most recent
print("Event from /v2/analyze:", ev2.outcome, ev2.matched_rule_ids, ev2.attack_category, ev2.risk_level, ev2.forwarding_status)

client.close()
