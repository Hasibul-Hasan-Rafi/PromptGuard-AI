from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p1 = content.find('<div class="card" id="security-posture-card"')
p2 = content.find('<div class="card"', p1 + 30)

print("security_card_start:", p1)
print("next_card_start:", p2)
print("card length:", p2 - p1)
with open("scratch/current_posture_card.html", "w", encoding="utf-8") as f:
    f.write(content[p1:p2])
print("Wrote scratch/current_posture_card.html")
