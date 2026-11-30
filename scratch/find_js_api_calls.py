with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "/api/soc" in line or "/api/ir" in line:
        print(f"Line {i+1}: {line.strip()[:90]}")

