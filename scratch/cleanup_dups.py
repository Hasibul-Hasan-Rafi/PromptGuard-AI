with open("backend/fastapi_app.py", "r", encoding="utf-8") as f:
    text = f.read()

import re
matches = list(re.finditer(r'@app\.post\("/api/ir/queue/\{item_id\}/release"\)', text))
reject_pos = text.find("def post_ir_reject")
close_pos = text.find("def post_ir_close")

# The block after post_ir_approve is from matches[0].start() to text.find("@app.post(\"/api/ir/queue/{item_id}/reject\")")
reject_start = text.find("@app.post(\"/api/ir/queue/{item_id}/reject\")")
block1 = text[matches[0].start():reject_start]

# The block after post_ir_reject is from matches[1].start() to text.find("@app.post(\"/api/ir/queue/{item_id}/close\")")
close_start = text.find("@app.post(\"/api/ir/queue/{item_id}/close\")")
block2 = text[matches[1].start():close_start]

print("Block1 length:", len(block1))
print("Block2 length:", len(block2))
assert len(block1) > 0 and len(block2) > 0

cleaned_text = text[:matches[0].start()] + text[reject_start:matches[1].start()] + text[close_start:]

with open("backend/fastapi_app.py", "w", encoding="utf-8") as f:
    f.write(cleaned_text)

print("Cleaned up successfully!")

