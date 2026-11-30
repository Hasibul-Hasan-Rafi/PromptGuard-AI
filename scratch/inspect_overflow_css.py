import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

# Search for fixed px widths in main content, cards, tables, pre, etc.
lines = css.splitlines()
print("--- SEARCH FOR FIXED WIDTHS > 300px OR OVERFLOW ISSUES IN CSS ---")
for i, line in enumerate(lines):
    if re.search(r'width:\s*\d{3,}px', line) or 'min-width' in line or 'overflow' in line:
        # print surrounding context
        ctx = '\n'.join(lines[max(0, i-2):min(len(lines), i+3)])
        # filter to interesting rules
        if any(k in ctx for k in ['grid', 'card', 'table', 'shell', 'main', 'panel', 'content', 'overview', 'gauge', 'chart']):
            print(f"Line {i+1}: {line.strip()}")
            print(ctx)
            print("-" * 40)

