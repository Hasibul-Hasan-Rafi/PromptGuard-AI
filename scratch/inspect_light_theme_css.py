import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(2900, min(3020, len(lines))):
    print(f"{i+1}: {lines[i]}", end='')

