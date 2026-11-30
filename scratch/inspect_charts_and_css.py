import re

with open('backend/templates/index.html', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()
style_end = next(i for i, l in enumerate(lines, 1) if '</style>' in l)

print("=== HARDCODED COLORS L1666..3590 & L4020..style_end ===")
color_re = re.compile(r'(?:#[0-9a-fA-F]{3,8}|rgba?\([^)]+\))')
for idx in list(range(1666, 3590)) + list(range(4020, style_end)):
    line = lines[idx - 1]
    if '[data-theme="light"]' in line:
        continue
    low = line.lower()
    if any(k in low for k in ('background', 'color:', 'border', 'box-shadow', 'fill:', 'stroke:')):
        matches = color_re.findall(line)
        suspicious = [m for m in matches if any(x in m.lower() for x in ('0, 0, 0', '15, 23, 42', '2, 6, 23', '17, 24, 39', '30, 41, 59', '255, 255, 255', '#0', '#1', '#2', '#3', '#e', '#d', '#f', '#a', '#b', '#c'))]
        if suspicious:
            print(f"L{idx}: {line.strip()[:130]}")

print("\n=== EXISTING CANVASES & GAUGES ===")
for m in re.finditer(r'<(?:canvas|svg)[^>]*id=["\']([^"\']+)["\']', text):
    ln = text[:m.start()].count('\n') + 1
    print(f"  L{ln}: {m.group(0)[:100]}")

print("\n=== EXISTING JS CHART / TELEMETRY / BENCHMARK FUNCTIONS ===")
for m in re.finditer(r'function\s+([a-zA-Z0-9_]+)\s*\(', text[text.find('<script>'):]):
    nm = m.group(1)
    if any(k in nm.lower() for k in ('ecg', 'gauge', 'chart', 'render', 'bench', 'deep', 'soc', 'def', 'theme', 'telemetry', 'fetch', 'analyze', 'update')):
        print("  fn:", nm)

