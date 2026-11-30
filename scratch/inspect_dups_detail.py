with open("backend/fastapi_app.py", "r", encoding="utf-8") as f:
    text = f.read()

import re
matches = list(re.finditer(r'@app\.post\("/api/ir/queue/\{item_id\}/release"\)', text))
# First match is at matches[0].start()
# Second match is at matches[1].start()
# Third match is at matches[2].start()

# Let's inspect where post_ir_reject and post_ir_close are
print("post_ir_reject:", text.find("def post_ir_reject"))
print("post_ir_close:", text.find("def post_ir_close"))
print("post_ir_release 0:", matches[0].start())
print("post_ir_release 1:", matches[1].start())
print("post_ir_release 2:", matches[2].start())

# Let's see what precedes release 0:
print("Preceding release 0:")
print(repr(text[matches[0].start()-150:matches[0].start()]))
print("Preceding release 1:")
print(repr(text[matches[1].start()-150:matches[1].start()]))
print("Preceding release 2:")
print(repr(text[matches[2].start()-150:matches[2].start()]))

