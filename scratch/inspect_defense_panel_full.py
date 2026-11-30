from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p_def = content.find('id="panel-defense"')
p_deep = content.find('id="panel-deep"')
def_section = content[p_def:p_deep]

with open("scratch/current_defense_panel.html", "w", encoding="utf-8") as f:
    f.write(def_section)

print("Wrote scratch/current_defense_panel.html, length:", len(def_section))
