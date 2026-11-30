with open("backend/fastapi_app.py", "r", encoding="utf-8") as f:
    text = f.read()

# Let's see the structure around post_ir_approve
import re
blocks = list(re.finditer(r'@app\.post\("/api/ir/queue/\{item_id\}/approve"\)', text))
print("Approve count:", len(blocks))
for b in blocks:
    print("At pos:", b.start())

release_blocks = list(re.finditer(r'@app\.post\("/api/ir/queue/\{item_id\}/release"\)', text))
print("Release count:", len(release_blocks))
for b in release_blocks:
    print("At pos:", b.start())

