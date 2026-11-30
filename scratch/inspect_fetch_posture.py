from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p = content.find('function fetchSecurityPosture')
if p != -1:
    print(content[p:p + 3500])
else:
    print("fetchSecurityPosture not found")

