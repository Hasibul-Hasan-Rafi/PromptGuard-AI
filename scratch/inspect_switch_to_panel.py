import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

s_start = text.find('<script>')
s_end = text.rfind('</script>')
js_code = text[s_start:s_end]
lines = js_code.splitlines()

for i in range(25, 75):
    print(f"{i+1}: {lines[i]}")

