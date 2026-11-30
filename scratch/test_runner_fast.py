import unittest
import os
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')
if '.' not in sys.path:
    sys.path.insert(0, '.')

loader = unittest.TestLoader()
files = sorted([f for f in os.listdir('tests') if f.startswith('test_') and f.endswith('.py')])

total_run = 0
total_passed = 0
total_skipped = 0
total_failed = 0
total_errors = 0

start_all = time.time()
for f in files:
    suite = loader.discover('tests', pattern=f)
    t0 = time.time()
    res = unittest.TestResult()
    suite.run(res)
    elapsed = time.time() - t0
    
    run_cnt = res.testsRun
    skip_cnt = len(res.skipped)
    fail_cnt = len(res.failures)
    err_cnt = len(res.errors)
    pass_cnt = run_cnt - skip_cnt - fail_cnt - err_cnt
    
    total_run += run_cnt
    total_passed += pass_cnt
    total_skipped += skip_cnt
    total_failed += fail_cnt
    total_errors += err_cnt
    
    status = "OK" if (fail_cnt == 0 and err_cnt == 0) else "FAIL"
    print(f"[{status}] {f:<35} run={run_cnt:<3} pass={pass_cnt:<3} skip={skip_cnt:<2} fail={fail_cnt:<2} err={err_cnt:<2} ({elapsed:.2f}s)")
    if fail_cnt > 0 or err_cnt > 0:
        for failure in res.failures:
            print("  FAIL:", failure[0], failure[1][:200])
        for error in res.errors:
            print("  ERR:", error[0], error[1][:200])

elapsed_all = time.time() - start_all
print("="*75)
print(f"TOTAL: run={total_run} pass={total_passed} skip={total_skipped} fail={total_failed} err={total_errors} ({elapsed_all:.2f}s)")
