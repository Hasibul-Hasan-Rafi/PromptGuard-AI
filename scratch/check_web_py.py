with open("backend/web.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

print("Lines in web.py:", len(lines))
for i, l in enumerate(lines):
    if "def do_GET" in l or "def do_POST" in l or "path.startswith" in l or "path ==" in l:
        print(f"  {i+1}: {l.strip()}")

