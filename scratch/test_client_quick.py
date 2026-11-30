import sys
sys.path.insert(0, ".")
from fastapi.testclient import TestClient
from backend.fastapi_app import create_fastapi_app

app = create_fastapi_app()
with TestClient(app) as client:
    resp = client.get("/health")
    print("Health response:", resp.status_code, resp.json())

