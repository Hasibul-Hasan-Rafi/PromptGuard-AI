import re

with open("backend/fastapi_app.py", "r", encoding="utf-8") as f:
    text = f.read()

for m in re.finditer(r'@app\.(?:get|post|put|delete)\([^)]+\)', text):
    call_line = m.group(0).split('\n')[0]
    if any(k in call_line.lower() for k in ["soc", "ir", "quarantine", "feedback", "event"]):
        print(call_line)

