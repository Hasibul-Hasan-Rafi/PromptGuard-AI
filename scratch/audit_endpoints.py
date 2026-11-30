import inspect
import sys
import os

sys.stdout.reconfigure(encoding='utf-8')

with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

print("--- FastAPI Detection/Analysis Routes ---")
for i, line in enumerate(lines):
    if line.strip().startswith('@app.') and any(k in line for k in ['detect', 'analyze', 'pipeline', 'scan', 'defense', 'xai', 'quarantine', 'audit', 'model']):
        print(f"L{i+1}: {line.strip()}")
        # print next few lines
        for j in range(i+1, min(i+6, len(lines))):
            print(f"   {lines[j].strip()}")

print("\n--- Detection Center calls in backend/templates/index.html ---")
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    html = f.read()

import re
fetch_calls = re.findall(r'fetch\([\'\"`]([^\'\"`]+)[\'\"`]', html)
print("Unique fetch URLs in index.html:")
for url in sorted(set(fetch_calls)):
    print(f"  {url}")

