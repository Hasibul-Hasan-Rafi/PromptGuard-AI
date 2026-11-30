import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i in range(10320, 10375):
    print(f"{i+1}: {lines[i]}", end='')

