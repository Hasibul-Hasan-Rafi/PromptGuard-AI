import sys, os
sys.path.insert(0, os.path.abspath("."))

from fastapi.testclient import TestClient
from backend.fastapi_app import create_fastapi_app
import time

t0 = time.time()
print("Creating app...")
app = create_fastapi_app()
print(f"App created in {time.time()-t0:.2f}s")

t0 = time.time()
print("Creating TestClient...")
client = TestClient(app, raise_server_exceptions=False)
print(f"TestClient created in {time.time()-t0:.2f}s")

t0 = time.time()
print("Sending request to /health...")
resp = client.get("/health")
print(f"Response in {time.time()-t0:.2f}s: status={resp.status_code}")
