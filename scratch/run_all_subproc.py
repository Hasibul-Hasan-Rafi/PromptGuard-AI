import subprocess
import os
import sys

sys.stdout.reconfigure(encoding='utf-8')

files = sorted([f for f in os.listdir('tests') if f.startswith('test_') and f.endswith('.py')])

results = []
for f in files:
    cmd = [sys.executable, "-m", "unittest", f"tests/{f}"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        # Parse output
        out = proc.stderr + proc.stdout
        # Look for "Ran X tests in Ys"
        import re
        m = re.search(r'Ran (\d+) tests? in ([\d\.]+)s', out)
        if m:
            cnt = int(m.group(1))
            secs = float(m.group(2))
            # check skipped
            m_skip = re.search(r'skipped=(\d+)', out)
            skip = int(m_skip.group(1)) if m_skip else 0
            # check failures/errors
            fail = "FAILED" in out
            results.append((f, cnt, secs, skip, fail, "OK" if not fail else "FAIL"))
            print(f"[{'OK' if not fail else 'FAIL'}] {f:<35} count={cnt:<3} time={secs:.2f}s skip={skip}", flush=True)
        else:
            print(f"[WARN] {f:<35} output: {out[:100]}", flush=True)
    except subprocess.TimeoutExpired:
        print(f"[TIMEOUT] {f:<35} timed out (>15s)", flush=True)
        results.append((f, 0, 15.0, 0, True, "TIMEOUT"))

print("\n--- Summary ---", flush=True)
total_tests = sum(r[1] for r in results)
total_skip = sum(r[3] for r in results)
failures = [r for r in results if r[4]]
print(f"Total tests: {total_tests}, Total skipped: {total_skip}, Failing files: {len(failures)}", flush=True)

