import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()

# lines 15-95 are :root
print("--- :ROOT VARIABLES ---")
for i in range(15, 95):
    if '--' in lines[i]:
        print(lines[i].strip())

print("\n--- [data-theme='light'] VARIABLES ---")
for i in range(2912, 2965):
    if '--' in lines[i]:
        print(lines[i].strip())

