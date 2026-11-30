import io
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.abspath("."))
sys.stdout.reconfigure(encoding='utf-8')

test_files = sorted([f[:-3] for f in os.listdir("tests") if f.startswith("test_") and f.endswith(".py")])
suite = unittest.TestSuite()
loader = unittest.TestLoader()

for tf in test_files:
    mod_name = f"tests.{tf}"
    try:
        mod_suite = loader.loadTestsFromName(mod_name)
        suite.addTest(mod_suite)
    except Exception as e:
        print(f"Error loading {mod_name}: {e}")

runner = unittest.TextTestRunner(verbosity=1)

start_time = time.perf_counter()
result = runner.run(suite)
elapsed = time.perf_counter() - start_time

print("=" * 60)
print(f"Total tests run: {result.testsRun}")
print(f"Passed: {result.testsRun - len(result.failures) - len(result.errors) - len(result.skipped)}")
print(f"Skipped: {len(result.skipped)}")
print(f"Failures: {len(result.failures)}")
print(f"Errors: {len(result.errors)}")
print(f"Elapsed: {elapsed:.2f}s")
print("=" * 60)

if not result.wasSuccessful():
    sys.exit(1)
else:
    print("ALL TESTS PASSED SUCCESSFULLY!")
