with open('backend/templates/index.html', encoding='utf-8') as f:
    text = f.read()

# Find HTML around safety-gauge-svg
idx = text.find('id="safety-gauge-svg"')
if idx != -1:
    print("--- HTML around safety-gauge-svg ---")
    print(text[idx-400:idx+1200])

# Find JS functions updating safety gauge
print("\n--- JS occurrences of safety-gauge or fetchSecurityPosture ---")
js_idx = text.find('function fetchSecurityPosture()')
if js_idx != -1:
    print(text[js_idx:js_idx+2000])

