import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

s_start = text.find('<script>')
s_end = text.rfind('</script>')
js_code = text[s_start:s_end]

lines = js_code.splitlines()
for i, line in enumerate(lines):
    if 'tab-overview' in line or 'panel-overview' in line or 'switchTab' in line or 'setActiveTab' in line or 'tab.addEventListener' in line:
        ctx = '\n'.join(lines[max(0, i-3):min(len(lines), i+15)])
        print(f"Line {i+1}:")
        print(ctx)
        print("-" * 50)

