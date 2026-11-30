import sys

sys.stdout.reconfigure(encoding='utf-8')
with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    lines = f.readlines()

print("--- LINES 5800-5825 ---")
for i in range(5799, min(5825, len(lines))):
    print(f"{i+1}: {lines[i]}", end='')

print("\n--- LINES 10300-10325 ---")
for i in range(10299, min(10325, len(lines))):
    print(f"{i+1}: {lines[i]}", end='')

