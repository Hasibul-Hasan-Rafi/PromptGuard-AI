import sys
sys.path.insert(0, ".")
from backend.fastapi_app import app

print("Total routes registered in FastAPI app:", len(app.routes))
for r in app.routes:
    methods = getattr(r, "methods", None)
    path = getattr(r, "path", None)
    name = getattr(r, "name", None)
    print(f"  {methods} {path} -> {name}")

