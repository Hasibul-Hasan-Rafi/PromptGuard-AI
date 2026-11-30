import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

idx = text.find('id="threat-gauge-meta-row"')
if idx != -1:
    print(text[idx:idx+2500])

