import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

print("--- SVG ELEMENTS IN HTML ---")
for i, line in enumerate(lines):
    if '<svg' in line and 'nav-glyph' not in line:
        print(f"Line {i+1}: {line.strip()[:100]}")

