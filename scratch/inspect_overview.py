import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

start = None
end = None
for i, line in enumerate(lines):
    if 'id="panel-overview"' in line:
        start = i
    if start is not None and i > start and ('id="panel-detection"' in line or 'id="panel-' in line):
        end = i
        break

print(f"panel-overview: lines {start+1} to {end+1}")
for i in range(start, min(start + 120, end)):
    print(f"{i+1}: {lines[i]}")

