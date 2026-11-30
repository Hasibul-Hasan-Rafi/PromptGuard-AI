import sys
sys.path.insert(0, '.')

from backend.pipeline.benchmark_engine import BenchmarkEngine
from backend.pipeline.threat_catalog import get_threat_catalog

catalog = get_threat_catalog()
catalog_map = {e.rule_id: e for e in catalog}

engine = BenchmarkEngine()
report = engine.run_benchmark(warmup_runs=1)
results = report['all_results']

total_rule_matches = 0
matched_records = []

for r in results:
    rules = r['actual_rules']
    if rules:
        total_rule_matches += len(rules)
        for rule_id in rules:
            in_catalog = rule_id in catalog_map
            entry = catalog_map.get(rule_id)
            matched_records.append({
                'fixture_id': r['fixture_id'],
                'category': r['category'],
                'rule_id': rule_id,
                'in_catalog': in_catalog,
                'threat_family': entry.threat_family if entry else 'UNREGISTERED',
                'rule_name': entry.name if entry else 'UNKNOWN'
            })

print('Total rule match occurrences:', total_rule_matches)
unique_rules = set(m['rule_id'] for m in matched_records)
print('Unique matched rules:', len(unique_rules), unique_rules)

unregistered = [m for m in matched_records if not m['in_catalog']]
print('Unregistered rules:', len(unregistered))

print('\nDetailed breakdown of all 45 matched rule attributions:')
for i, m in enumerate(matched_records, 1):
    print(f"{i:2d}. [{m['fixture_id']}] {m['rule_id']} ({m['threat_family']}) - {m['rule_name']}")
