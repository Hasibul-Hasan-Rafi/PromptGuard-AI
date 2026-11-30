import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

for i in range(3098, 3261):
    print(lines[i])

