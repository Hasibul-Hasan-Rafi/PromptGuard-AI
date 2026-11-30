import asyncio
import sys

print("Python version:", sys.version)
print("Testing asyncio.Runner...")

async def test_coro():
    print("Inside test_coro")
    return "OK"

try:
    with asyncio.Runner() as runner:
        print("Runner created")
        res = runner.run(test_coro())
        print("Result:", res)
except Exception as e:
    print("Exception:", e)
print("Done")

