import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

idx = text.find('id="threat-gauge-card"')
if idx != -1:
    print(text[idx+1200:idx+3500])

