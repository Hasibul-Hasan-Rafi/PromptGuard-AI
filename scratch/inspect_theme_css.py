import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

lines = css.splitlines()
for i, line in enumerate(lines):
    if 'data-theme' in line:
        ctx = '\n'.join(lines[i:min(len(lines), i+45)])
        print(f"Line {i+1}: {line}")
        print(ctx)
        print("=" * 60)

