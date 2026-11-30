import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

print("=== L335 to L385 (post_analyze) ===")
for i in range(334, 385):
    print(f"{i+1}: {lines[i]}", end='')

print("\n=== L385 to L475 (post_v2_analyze) ===")
for i in range(384, 475):
    print(f"{i+1}: {lines[i]}", end='')

