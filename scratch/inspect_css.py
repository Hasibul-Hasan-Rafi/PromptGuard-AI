import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

# Find the <style> block
style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

# Let's search for rules on shell, sidebar, primary-nav, sidebar-footer, app-main, content-main, overview-grid, card
rules = [
    r'\.shell\s*\{[^}]+\}',
    r'\.sidebar\s*\{[^}]+\}',
    r'\.primary-nav\s*\{[^}]+\}',
    r'\.sidebar-footer\s*\{[^}]+\}',
    r'\.app-main\s*\{[^}]+\}',
    r'\.content-main\s*\{[^}]+\}',
    r'\.topbar\s*\{[^}]+\}',
    r'\.overview-grid\s*\{[^}]+\}',
    r'\.card\s*\{[^}]+\}'
]

for r in rules:
    matches = re.findall(r, css)
    print(f"--- MATCHES FOR {r} ---")
    for m in matches:
        print(m)
        print()

