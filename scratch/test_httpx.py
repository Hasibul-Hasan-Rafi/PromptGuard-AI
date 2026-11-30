import sys
sys.path.insert(0, ".")
import asyncio
import httpx
from backend.fastapi_app import create_fastapi_app

async def main():
    app = create_fastapi_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")
        print("Health response:", resp.status_code, resp.json())

asyncio.run(main())
