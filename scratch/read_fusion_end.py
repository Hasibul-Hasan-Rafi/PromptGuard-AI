import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/pipeline/detection_fusion.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, line in enumerate(lines[320:]):
    print(f"{i+321}: {line}", end='')

