import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/pipeline/layer1_heuristic.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, line in enumerate(lines[119:240]):
    print(f"{i+120}: {line}", end='')

