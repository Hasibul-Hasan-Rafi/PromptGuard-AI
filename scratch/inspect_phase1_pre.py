import sys
sys.stdout.reconfigure(encoding='utf-8')

print("=== CHECKING POST /analyze and POST /v2/analyze in backend/fastapi_app.py ===")
with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    text = f.read()

import re
# Find /analyze and /v2/analyze implementations in fastapi_app.py
for match in re.finditer(r'@app\.post\([\'\"]/(?:v2/)?analyze[\'\"]\)', text):
    start = match.start()
    end = min(len(text), start + 2500)
    print("--------------------------------------------------")
    print(text[start:end])

print("\n=== CHECKING /analyze and /v2/analyze in backend/web.py ===")
with open('backend/web.py', 'r', encoding='utf-8') as f:
    text_web = f.read()

for match in re.finditer(r'def (?:do_POST|handle_analyze|handle_v2_analyze|_handle_analyze)[^\n]*', text_web):
    print(match.group(0))

for match in re.finditer(r'[\'\"]/(?:v2/)?analyze[\'\"]', text_web):
    start = max(0, match.start() - 100)
    end = min(len(text_web), match.end() + 500)
    print("--------------------------------------------------")
    print(text_web[start:end])

