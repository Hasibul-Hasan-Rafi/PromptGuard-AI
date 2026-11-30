from pathlib import Path

lines = Path("backend/templates/index.html").read_text(encoding="utf-8").splitlines()

for i, l in enumerate(lines):
    if 'class="sidebar-footer"' in l:
        print(f"Line {i+1}:")
        print("\n".join(lines[i-5:i+35]))
        break

