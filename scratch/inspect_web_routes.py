import re

with open("backend/web.py", "r", encoding="utf-8") as f:
    text = f.read()

for line in text.splitlines():
    if line.strip().startswith("@app.route") or line.strip().startswith("@"):
        print(line[:80])

