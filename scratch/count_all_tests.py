import unittest
import importlib
import os
import sys

sys.path.insert(0, ".")
loader = unittest.TestLoader()
test_files = sorted([f for f in os.listdir("tests") if f.startswith("test_") and f.endswith(".py")])

total = 0
print(f"{'Test File':<40} {'Tests':<8}")
print("-" * 50)
for tf in test_files:
    mod_name = f"tests.{tf[:-3]}"
    mod = importlib.import_module(mod_name)
    suite = loader.loadTestsFromModule(mod)
    count = suite.countTestCases()
    total += count
    print(f"{tf:<40} {count:<8}")

print("-" * 50)
print(f"{'Total':<40} {total:<8}")
