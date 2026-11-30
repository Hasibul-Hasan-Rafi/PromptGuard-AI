import sys
import re

sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

endpoints = ['/analyze', '/v2/analyze', '/pipeline/analyze', '/pipeline/defense']
for ep in endpoints:
    pos = 0
    while True:
        idx = text.find(ep, pos)
        if idx == -1:
            break
        print(f"\n--- Found {ep} at character {idx} ---")
        start = max(0, idx - 200)
        end = min(len(text), idx + 250)
        print(text[start:end])
        pos = idx + len(ep)

