import sys
sys.path.insert(0, ".")
print("1. import fastapi")
import fastapi
print("2. import TestClient")
from fastapi.testclient import TestClient
print("3. create simple app")
simple_app = fastapi.FastAPI()
@simple_app.get("/ping")
def ping():
    return {"ping": "pong"}
print("4. TestClient(simple_app)")
c = TestClient(simple_app)
print("5. send get request")
r = c.get("/ping")
print("6. response:", r.json())

