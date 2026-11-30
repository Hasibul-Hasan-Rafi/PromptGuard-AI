from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p_def = content.find('id="panel-defense"')
if p_def != -1:
    p_deep = content.find('id="panel-deep"')
    print(f"panel-defense from {p_def} to {p_deep}")
    print("panel-defense length:", p_deep - p_def)
    print(content[p_def:p_def + 1000])

