import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

classes = [
    r'\.overview-lower',
    r'\.security-posture-card',
    r'\.safety-gauge-layout',
    r'\.posture-status-grid',
    r'\.soc-metrics-grid',
    r'\.quick-links',
    r'\.inventory-list',
    r'\.topbar',
    r'\.shell',
    r'\.sidebar'
]

for c in classes:
    m = re.findall(c + r'\s*\{[^}]+\}', css)
    print(f"--- MATCHES FOR {c} ---")
    for item in m:
        print(item)

