from pathlib import Path

lines = Path("backend/templates/index.html").read_text(encoding="utf-8").splitlines()

for i, l in enumerate(lines):
    if '[data-theme="light"] {' in l:
        print(f"Line {i+1}:")
        print("\n".join(lines[i:i+60]))
        break

