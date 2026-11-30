import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.pipeline.benchmark_engine import BenchmarkEngine

be = BenchmarkEngine()
rep = be.run_benchmark(warmup_runs=1)
for r in rep['all_results']:
    fix_id = r['fixture_id']
    lbl = r['label']
    verdict = r['actual_verdict']
    act = r['actual_action']
    rules = r['actual_rules']
    pas = r['assertion_passed']
    print(f"{fix_id:<15} | {lbl:<9} | {verdict:<9} | {act:<6} | Pass: {str(pas):<5} | Rules: {rules}")
