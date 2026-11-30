import sys
import os

sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0, '.')

from backend.pipeline.threat_catalog import get_threat_catalog

entries = get_threat_catalog()
print(f"Total threat catalog entries: {len(entries)}")

status_counts = {}
for e in entries:
    st = e.implementation_status
    status_counts[st] = status_counts.get(st, 0) + 1

print("Status counts:", status_counts)
print(f"\n{'Rule ID':<18} | {'Status':<12} | {'Severity':<10} | {'Layer':<16} | Name")
print("-" * 80)
for e in entries:
    print(f"{e.rule_id:<18} | {e.implementation_status:<12} | {e.severity:<10} | {e.detection_layer:<16} | {e.name}")
