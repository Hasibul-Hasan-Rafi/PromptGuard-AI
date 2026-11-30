import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

# Find the sidebar in the HTML
print("--- SIDEBAR HTML ---")
for i, line in enumerate(lines):
    if '<nav class="sidebar"' in line or 'class="sidebar"' in line or 'sidebar-footer' in line or 'id="sidebar"' in line:
        print(f"Line {i+1}: {line}")

# Let's inspect lines 3090-3300 to see the sidebar markup in full
print("\n--- LINES 3090-3300 ---")
for i in range(3089, min(3300, len(lines))):
    print(f"{i+1}: {lines[i]}")

