import sys
import os

sys.stdout.reconfigure(encoding='utf-8')

print("="*60)
print("1. INSPECTING backend/detector.py")
print("="*60)
with open('backend/detector.py', 'r', encoding='utf-8') as f:
    text = f.read()

# Look for rules defined in detector.py
for line in text.splitlines():
    if "Rule(" in line or "REGEX" in line or "PATTERNS" in line or "PG-INJ" in line or "class " in line or "def " in line:
        print(f"  {line.strip()[:100]}")

print("\n" + "="*60)
print("2. INSPECTING backend/pipeline/orchestrator.py")
print("="*60)
with open('backend/pipeline/orchestrator.py', 'r', encoding='utf-8') as f:
    text = f.read()
print(text[:2500])

print("\n" + "="*60)
print("3. INSPECTING backend/pipeline/layer1_heuristic.py")
print("="*60)
with open('backend/pipeline/layer1_heuristic.py', 'r', encoding='utf-8') as f:
    text = f.read()
for line in text.splitlines():
    if "class " in line or "def " in line or "rule" in line.lower() or "regex" in line.lower():
        print(f"  {line.strip()[:100]}")

print("\n" + "="*60)
print("4. INSPECTING backend/pipeline/layer2_semantic.py")
print("="*60)
with open('backend/pipeline/layer2_semantic.py', 'r', encoding='utf-8') as f:
    text = f.read()
print(text)

print("\n" + "="*60)
print("5. INSPECTING backend/pipeline/layer3_ml.py")
print("="*60)
with open('backend/pipeline/layer3_ml.py', 'r', encoding='utf-8') as f:
    text = f.read()
print(text)

print("\n" + "="*60)
print("6. INSPECTING backend/pipeline/layer4_multiturn.py")
print("="*60)
with open('backend/pipeline/layer4_multiturn.py', 'r', encoding='utf-8') as f:
    text = f.read()
print(text[:2000])

print("\n" + "="*60)
print("7. INSPECTING backend/pipeline/layer5_indirect.py")
print("="*60)
with open('backend/pipeline/layer5_indirect.py', 'r', encoding='utf-8') as f:
    text = f.read()
print(text[:2000])

