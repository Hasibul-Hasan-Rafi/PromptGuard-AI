import unittest
import sys
import time

sys.stdout.reconfigure(encoding='utf-8')

loader = unittest.TestLoader()
suite = loader.discover('tests', pattern='test_*.py')

total_tests = suite.countTestCases()
print(f"Discovered {total_tests} test cases across test suite.")

runner = unittest.TextTestRunner(verbosity=1)
start = time.time()
res = runner.run(suite)
elapsed = time.time() - start

print(f"\nExecution took {elapsed:.2f}s")
print(f"Tests run: {res.testsRun}")
print(f"Passed: {res.testsRun - len(res.failures) - len(res.errors) - len(res.skipped)}")
print(f"Skipped: {len(res.skipped)}")
print(f"Failures: {len(res.failures)}")
print(f"Errors: {len(res.errors)}")

