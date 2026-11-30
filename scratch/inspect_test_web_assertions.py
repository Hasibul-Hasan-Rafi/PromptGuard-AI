import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('tests/test_web.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

for i, line in enumerate(lines):
    if any(k in line for k in ['/analyze', '/v2/analyze', 'post_json', 'post_v2']):
        for j in range(max(0, i-2), min(len(lines), i+15)):
            print(f"{j+1}: {lines[j]}", end='')
        print("\n" + "-"*40)

