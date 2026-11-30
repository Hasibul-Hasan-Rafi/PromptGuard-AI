import sys
import re

sys.stdout.reconfigure(encoding='utf-8')

print("=== THREAT CATALOG ENTRIES ===")
with open('backend/pipeline/threat_catalog.py', 'r', encoding='utf-8') as f:
    text = f.read()

# Find rule definitions
# e.g., ThreatRule(rule_id="...", name="...", category=..., severity=...)
matches = re.findall(r'ThreatRule\s*\(\s*rule_id\s*=\s*["\']([^"\']+)["\'].*?name\s*=\s*["\']([^"\']+)["\'].*?category\s*=\s*([^,\n]+).*?severity\s*=\s*([^,\n\)]+)', text, re.DOTALL)

print(f"Parsed {len(matches)} ThreatRule entries:")
for rid, name, cat, sev in matches:
    print(f"  {rid:<18} | {sev.strip():<15} | {cat.strip():<25} | {name.strip()}")

print("\n=== OUTPUT GUARDRAILS ===")
with open('backend/pipeline/output_guardrails.py', 'r', encoding='utf-8') as f:
    print(f.read())

