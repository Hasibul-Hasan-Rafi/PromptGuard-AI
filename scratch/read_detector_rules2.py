import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/detector.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, line in enumerate(lines[100:130]):
    print(f"{i+101}: {line}", end='')

