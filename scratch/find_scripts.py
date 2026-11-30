import sys, re

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

matches = [m for m in re.finditer(r'</?script', text, re.IGNORECASE)]
for m in matches:
    line_no = text[:m.start()].count('\n') + 1
    # print context
    line_start = text.rfind('\n', 0, m.start()) + 1
    line_end = text.find('\n', m.end())
    if line_end == -1: line_end = len(text)
    print(f"Line {line_no}: {text[line_start:line_end].strip()}")

