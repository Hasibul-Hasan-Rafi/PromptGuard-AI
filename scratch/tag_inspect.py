from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p1 = content.find('id="security-posture-card"')
start = content.rfind('<div class="card', 0, p1)
next_card = content.find('<div class="card', p1)

print("start:", start)
print("next_card:", next_card)
with open("scratch/current_posture_card.html", "w", encoding="utf-8") as f:
    f.write(content[start:next_card])
print("Wrote scratch/current_posture_card.html, size:", next_card - start)
