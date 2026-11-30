with open("backend/web.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if "if path == " in line or "elif path == " in line:
        if "/api/" in line:
            print(f"GET Line {i+1}: {line.strip()[:80]}")
    if "if request_path == " in line or "elif request_path == " in line:
        if "/api/" in line:
            print(f"POST Line {i+1}: {line.strip()[:80]}")

