from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p1 = content.find('id="security-posture-card"')
print(content[p1 + 3500:p1 + 6000])

