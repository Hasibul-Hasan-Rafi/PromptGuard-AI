import sys
import re

sys.stdout.reconfigure(encoding='utf-8')

print("=== CORE_RULES in backend/pipeline/layer1_heuristic.py ===")
with open('backend/pipeline/layer1_heuristic.py', 'r', encoding='utf-8') as f:
    text = f.read()

# Extract CORE_RULES definition block
m = re.search(r'CORE_RULES\s*:\s*tuple\[.*?\]\s*=\s*\((.*?)\)\n\n', text, re.DOTALL)
if m:
    core_block = m.group(1)
    # find tuples ("ID", pattern, "category")
    matches = re.findall(r'\(\s*["\']([^"\']+)["\']\s*,\s*([^,]+),\s*["\']([^"\']+)["\']\s*\)', core_block)
    for rule_id, pat, cat in matches:
        print(f"  {rule_id}: cat={cat}")
else:
    print("Could not regex CORE_RULES, dumping raw lines containing rule IDs:")
    for line in text.splitlines():
        if "PG-INJ-" in line or "PG-STR-" in line:
            print(f"  {line.strip()}")

print("\n=== THREAT CATALOG RULES ===")
with open('backend/pipeline/threat_catalog.py', 'r', encoding='utf-8') as f:
    text_tc = f.read()

catalog_rules = re.findall(r'rule_id\s*=\s*["\']([^"\']+)["\']', text_tc)
print(f"Threat catalog total rule references: {len(catalog_rules)}")
print(f"Unique rule IDs in catalog: {len(set(catalog_rules))}")
for rid in sorted(set(catalog_rules)):
    print(f"  {rid}")
