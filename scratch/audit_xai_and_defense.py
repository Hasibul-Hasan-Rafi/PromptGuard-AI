import sys
sys.stdout.reconfigure(encoding='utf-8')

print("=== INSPECTING backend/pipeline/explanation.py ===")
with open('backend/pipeline/explanation.py', 'r', encoding='utf-8') as f:
    xai_text = f.read()

print(f"Total lines in explanation.py: {len(xai_text.splitlines())}")
for line in xai_text.splitlines():
    if "class " in line or "def " in line or "shap" in line.lower() or "lime" in line.lower() or "attribution" in line.lower():
        print(f"  {line.strip()[:100]}")

print("\n=== INSPECTING backend/pipeline/defense.py ===")
with open('backend/pipeline/defense.py', 'r', encoding='utf-8') as f:
    def_text = f.read()

print(f"Total lines in defense.py: {len(def_text.splitlines())}")
for line in def_text.splitlines():
    if "class " in line or "def " in line or "enum" in line.lower() or "sanitize" in line.lower() or "quarantine" in line.lower() or "block" in line.lower():
        print(f"  {line.strip()[:100]}")

