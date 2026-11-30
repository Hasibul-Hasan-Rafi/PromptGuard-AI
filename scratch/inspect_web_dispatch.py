with open("backend/web.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "def do_GET" in line or "def do_POST" in line:
        print(f"Line {i+1}: {line.strip()}")
    if "path == " in line or "path.startswith(" in line:
        print(f"Line {i+1}: {line.strip()}")

