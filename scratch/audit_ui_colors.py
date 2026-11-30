import re

with open('backend/templates/index.html', encoding='utf-8') as f:
    lines = f.read().split('<script>')[0].splitlines()

# Find ALL lines with background/color/border/stroke/fill containing hex or rgba outside :root (lines 1-130) and outside [data-theme="light"] lines
color_re = re.compile(r'(?:#[0-9a-fA-F]{3,8}|rgba?\([^)]+\))')
for idx, line in enumerate(lines, 1):
    if idx <= 130:
        continue
    if '[data-theme="light"]' in line:
        continue
    # Skip [data-theme="light"] multi-line rule lines (approx 3600-4015)
    if 3590 <= idx <= 4020:
        continue
    low = line.lower()
    if any(k in low for k in ('background', 'color:', 'border', 'stroke=', 'fill=', 'box-shadow')):
        # Check if line has dark/pale literals NOT wrapped in var(...) or fallback only
        matches = color_re.findall(line)
        # Print hardcoded non-accent dark or pale text colors
        suspicious = []
        for m in matches:
            ml = m.lower()
            if any(x in ml for x in ('0, 0, 0', '15, 23, 42', '2, 6, 23', '17, 24, 39', '30, 41, 59', '255, 255, 255', '#0', '#1', '#2', '#3', '#e', '#d', '#f', '#a', '#b', '#c')):
                suspicious.append(m)
        if suspicious:
            print(f"L{idx}: {line.strip()[:140]}")
