import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()
print(f"Total lines: {len(lines)}")

# Find all script opening and closing positions
scripts_open = [(m.start(), text[:m.start()].count('\n') + 1) for m in re.finditer(r'<script\b[^>]*>', text, re.IGNORECASE)]
scripts_close = [(m.start(), text[:m.start()].count('\n') + 1) for m in re.finditer(r'</script>', text, re.IGNORECASE)]
print(f"Total <script>: {len(scripts_open)}, Total </script>: {len(scripts_close)}")
for (o_pos, o_line), (c_pos, c_line) in zip(scripts_open, scripts_close):
    print(f"  Script block: lines {o_line} -> {c_line}")

divs_open = len(re.findall(r'<div\b', text, re.IGNORECASE))
divs_close = len(re.findall(r'</div>', text, re.IGNORECASE))
print(f"Total <div: {divs_open}, Total </div>: {divs_close}")

# Let's check the DOM structure of sidebar and main
sidebar_indices = [i for i, line in enumerate(lines) if 'sidebar' in line.lower() and ('class=' in line or 'id=' in line)]
print(f"Lines mentioning sidebar in class/id: {len(sidebar_indices)}")
for idx in sidebar_indices[:10]:
    print(f"  Line {idx+1}: {lines[idx].strip()}")

