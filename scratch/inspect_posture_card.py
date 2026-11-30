from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p1 = content.find('id="security-posture-card"')
if p1 != -1:
    print(content[p1:p1 + 2500])
else:
    print("security-posture-card NOT FOUND")

