from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p = content.find("inherently safe")
if p != -1:
    print(content[p-100:p+100])
else:
    print("inherently safe not found")

