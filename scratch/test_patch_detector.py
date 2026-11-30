import sys
import unittest
sys.stdout.reconfigure(encoding='utf-8')
sys.path.insert(0, '.')

import backend.detector as det
from backend.pipeline.orchestrator import FiveLayerPipeline

orig_detect = det.detect_prompt_injection

def unified_detect(text: str) -> det.DetectionResult:
    if not isinstance(text, str):
        return det.DetectionResult(status="invalid_input", matched_rule_ids=())
    if not text.strip():
        return det.DetectionResult(status="no_rule_matched", matched_rule_ids=())
    res = FiveLayerPipeline().scan(text)
    return res.to_legacy_result()

# Temporarily monkey patch det.detect_prompt_injection
det.detect_prompt_injection = unified_detect

# Run test_detector.py
loader = unittest.TestLoader()
suite = loader.loadTestsFromName('tests.test_detector')
result = unittest.TestResult()
suite.run(result)

print(f"Ran {result.testsRun} tests in test_detector.py")
print(f"Passed: {result.testsRun - len(result.failures) - len(result.errors)}")
print(f"Failures: {len(result.failures)}")
print(f"Errors: {len(result.errors)}")

if result.failures:
    for f in result.failures:
        print("FAIL:", f[0])
        print(f[1][:300])

if result.errors:
    for e in result.errors:
        print("ERR:", e[0])
        print(e[1][:300])

