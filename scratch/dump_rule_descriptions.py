import sys
sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0, '.')

from backend.pipeline.threat_catalog import get_threat_catalog

entries = get_threat_catalog()
for e in entries:
    print(f'      "{e.rule_id}": "{e.description}",')

