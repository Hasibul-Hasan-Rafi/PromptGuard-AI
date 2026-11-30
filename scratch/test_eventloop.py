import asyncio
print("1. import asyncio OK")
loop = asyncio.new_event_loop()
print("2. new_event_loop OK")
async def hello(): return "world"
print("3. running until complete...")
res = loop.run_until_complete(hello())
print("4. result:", res)
loop.close()
print("5. closed OK")

