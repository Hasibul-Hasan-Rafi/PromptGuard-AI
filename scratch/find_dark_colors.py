import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

style_start = text.find('<style>')
style_end = text.find('</style>')
css = text[style_start:style_end]

dark_colors = [
    r'#0b1322', r'#0f172a', r'#1e293b', r'#263c56', r'#344960',
    r'#12223a', r'#0e1b2e', r'#101e32', r'#07111f', r'#0b1727',
    r'rgba\(15,\s*23,\s*42', r'rgba\(11,\s*19,\s*34'
]

lines = css.splitlines()
print("--- HARDCODED DARK COLORS IN CSS ---")
for i, line in enumerate(lines):
    for c in dark_colors:
        if re.search(c, line, re.IGNORECASE):
            # print rule header if possible
            j = i
            while j > 0 and '{' not in lines[j]:
                j -= 1
            print(f"Line {i+1} [{lines[j].strip()}]: {line.strip()}")
            break

