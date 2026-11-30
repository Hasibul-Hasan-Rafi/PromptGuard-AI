import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

for m in re.finditer(r'\.quick-link[^{]*\{[^}]+\}', css):
    print(m.group(0))
    print()

