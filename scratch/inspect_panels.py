from pathlib import Path

path = Path("backend/templates/index.html")
lines = path.read_text(encoding="utf-8").splitlines()

for i, l in enumerate(lines):
    for panel in ["panel-overview", "panel-detection", "panel-context", "panel-deep", "panel-defense", "panel-defense-lab", "panel-catalog", "panel-xai", "panel-auditor", "panel-soc", "panel-ir", "panel-feedback", "panel-governance", "panel-reports"]:
        if f'id="{panel}"' in l:
            print(f"{panel}: line {i+1}")

