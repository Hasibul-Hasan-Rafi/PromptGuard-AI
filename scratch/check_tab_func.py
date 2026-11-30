from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p = 187800
print(content[p:p+600])

