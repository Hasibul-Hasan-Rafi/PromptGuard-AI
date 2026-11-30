import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()
for i, line in enumerate(lines):
    if 'nav-tab' in line and ('document.querySelectorAll' in line or 'addEventListener' in line or 'navTabs' in line):
        ctx = '\n'.join(lines[max(0, i-2):min(len(lines), i+25)])
        print(f"Line {i+1}:")
        print(ctx)
        print("=" * 60)

