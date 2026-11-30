import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

def print_range(start, end):
    for i in range(start-1, min(end, len(lines))):
        print(f"{i+1}: {lines[i]}", end='')

print("=== /api/v1/guard/context-scan (L1542) ===")
print_range(1542, 1610)

print("\n=== /api/v1/audit/system-prompt (L1485) ===")
print_range(1485, 1541)

