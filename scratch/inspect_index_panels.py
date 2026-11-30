with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "panel-soc" in line or "panel-ir" in line or "tab-soc" in line or "tab-ir" in line:
        print(f"Line {i+1}: {line.strip()[:100]}")

