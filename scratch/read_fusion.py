import sys
sys.stdout.reconfigure(encoding='utf-8')

print("=== INSPECTING backend/pipeline/detection_fusion.py ===")
with open('backend/pipeline/detection_fusion.py', 'r', encoding='utf-8') as f:
    fusion_text = f.read()

lines = fusion_text.splitlines()
print(f"Total lines: {len(lines)}")
for i, line in enumerate(lines[:100]):
    print(f"{i+1}: {line}")

print("\n... searching for fusion logic ...")
for i, line in enumerate(lines):
    if "def fuse(" in line or "class DetectionFusionEngine" in line or "def calculate_risk" in line:
        for j in range(i, min(i+40, len(lines))):
            print(f"{j+1}: {lines[j]}")

