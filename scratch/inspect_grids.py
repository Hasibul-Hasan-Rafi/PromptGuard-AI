import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

lines = css.splitlines()
for i, line in enumerate(lines):
    if 'grid-template-columns' in line:
        ctx = '\n'.join(lines[max(0, i-3):min(len(lines), i+3)])
        print(f"Line {i+1}: {line.strip()}")
        print(ctx)
        print("-" * 50)

