import sys
sys.stdout.reconfigure(encoding='utf-8')

print("=== LAYER 2 SEMANTIC ===")
with open('backend/pipeline/layer2_semantic.py', 'r', encoding='utf-8') as f:
    print(f.read())

print("\n=== LAYER 3 ML ===")
with open('backend/pipeline/layer3_ml.py', 'r', encoding='utf-8') as f:
    print(f.read())

