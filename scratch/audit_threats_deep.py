import sys
import os

sys.stdout.reconfigure(encoding='utf-8')

print("=== CHECKING RED TEAM SCENARIOS IN red_team.py ===")
with open('backend/pipeline/red_team.py', 'r', encoding='utf-8') as f:
    text_rt = f.read()

for line in text_rt.splitlines():
    if "class " in line or "def " in line or "SCENARIO" in line or "category" in line:
        print(f"  {line.strip()[:100]}")

print("\n=== CHECKING SYSTEM PROMPT AUDIT IN system_prompt_audit.py ===")
with open('backend/pipeline/system_prompt_audit.py', 'r', encoding='utf-8') as f:
    text_spa = f.read()

for line in text_spa.splitlines():
    if "class " in line or "def " in line or "SYS-" in line or "rule" in line.lower():
        print(f"  {line.strip()[:100]}")

