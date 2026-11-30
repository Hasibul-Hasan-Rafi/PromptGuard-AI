import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()
for i, line in enumerate(lines[:3095]):
    if 'posture' in line.lower():
        print(f"Line {i+1}: {line}")

