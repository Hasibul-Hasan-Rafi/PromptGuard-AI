import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/fastapi_app.py', 'r', encoding='utf-8') as f:
    lines = f.readlines()

print("=== /v2/analyze L415 to L475 ===")
for i in range(414, min(475, len(lines))):
    print(f"{i+1}: {lines[i]}", end='')

print("\n=== v2_detection_payload search ===")
for i, l in enumerate(lines):
    if "def v2_detection_payload" in l or "v2_detection_payload(" in l:
        print(f"L{i+1}: {l.strip()}")
        for j in range(i, min(i+35, len(lines))):
            print(f"  {lines[j]}", end='')
        break

