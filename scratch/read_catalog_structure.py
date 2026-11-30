import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/pipeline/threat_catalog.py', 'r', encoding='utf-8') as f:
    text = f.read()

lines = text.splitlines()
print(f"Lines in threat_catalog.py: {len(lines)}")
for i, l in enumerate(lines[:60]):
    print(f"{i+1}: {l}")

for i, l in enumerate(lines):
    if "class ThreatCatalog" in l or "DEFAULT_CATALOG" in l or "THREAT_CATALOG" in l or "CATALOG_RULES" in l:
        for j in range(max(0, i-5), min(len(lines), i+40)):
            print(f"{j+1}: {lines[j]}")
        break

