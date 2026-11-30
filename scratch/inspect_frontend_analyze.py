import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

idx = text.find('fetch("/v2/analyze"')
if idx != -1:
    print("Found fetch('/v2/analyze') at:", idx)
    print(text[idx-200:idx+2500])

