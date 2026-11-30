import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

idx = text.find('const validRuleIds = Array.isArray(matchedRuleIds)')
if idx != -1:
    print(text[idx:idx+3500])

