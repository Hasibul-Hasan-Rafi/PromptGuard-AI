import asyncio

asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

async def f():
    return 42

print("Running with WindowsSelectorEventLoopPolicy...")
print(asyncio.run(f()))
print("Done!")
