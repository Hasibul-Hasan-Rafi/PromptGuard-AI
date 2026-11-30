import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

start = None
end = None
for i, line in enumerate(lines):
    if '<nav class="sidebar"' in line:
        start = i
    if start is not None and '</nav>' in line:
        end = i
        break

print(f"Sidebar in HTML: line {start+1} to {end+1}")
print("START LINE:", lines[start])
print("END LINE:", lines[end])

