import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

print("--- THEME CSS VARIABLES ---")
for i, line in enumerate(lines[:100]):
    if '--' in line:
        print(f"Line {i+1}: {line}")

print("\n--- THEME JS FUNCTIONS ---")
for i, line in enumerate(lines):
    if 'theme' in line.lower() and ('function' in line or 'const ' in line or 'let ' in line or 'var ' in line or 'class' in line):
        print(f"Line {i+1}: {line.strip()}")

