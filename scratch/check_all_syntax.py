"""
Full-Project Automated Syntax & Runtime Audit
Checks:
1. Inline <script> blocks in all HTML files via node --check
2. Standalone JS files via node --check
3. Python files via py_compile
4. CSS files (balanced braces and basic syntax)
5. JSON files (valid JSON parsing)
6. Model baseline 5 protected hashes
"""

import sys
import os
import glob
import json
import re
import subprocess
import py_compile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def check_html_inline_scripts():
    print("\n--- [1] Checking HTML Inline <script> Blocks via node --check ---")
    html_files = list(ROOT.glob("backend/templates/**/*.html")) + list(ROOT.glob("extension/**/*.html"))
    total_scripts = 0
    errors = []

    for html_file in html_files:
        rel_path = html_file.relative_to(ROOT)
        content = html_file.read_text(encoding="utf-8", errors="replace")
        
        # Regex to find <script> tags without src
        # Matches <script ...>...</script>
        script_pattern = re.compile(r'<script(?![^>]*\bsrc\b)([^>]*)>(.*?)</script>', re.DOTALL | re.IGNORECASE)
        matches = list(script_pattern.finditer(content))
        
        for idx, match in enumerate(matches):
            total_scripts += 1
            script_body = match.group(2)
            # Skip empty or whitespace-only scripts
            if not script_body.strip():
                continue
            
            # Count line offset in HTML file to give accurate line numbers
            start_pos = match.start(2)
            line_offset = content[:start_pos].count('\n') + 1

            # Write script to a temporary file
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tmp:
                tmp_path = tmp.name
                tmp.write(script_body)
            
            try:
                res = subprocess.run(
                    ["node", "--check", tmp_path],
                    capture_output=True,
                    text=True
                )
                if res.returncode != 0:
                    err_msg = res.stderr or res.stdout
                    # Try to map temp file line numbers back to HTML line numbers
                    errors.append({
                        "file": str(rel_path),
                        "script_idx": idx + 1,
                        "line_offset": line_offset,
                        "details": err_msg.replace(tmp_path, f"{rel_path} (offset ~{line_offset})")
                    })
            finally:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)

    print(f"Scanned {len(html_files)} HTML files, {total_scripts} inline script blocks.")
    if errors:
        print(f"[FAIL] Found {len(errors)} script syntax error(s):")
        for err in errors:
            print(f"\n>> {err['file']} (script #{err['script_idx']} starting around line {err['line_offset']}):")
            print(err['details'].strip())
        return False
    else:
        print("[PASS] 100% of HTML inline <script> blocks passed node --check without errors.")
        return True

def check_standalone_js():
    print("\n--- [2] Checking Standalone JS Files via node --check ---")
    js_files = (
        list(ROOT.glob("backend/static/**/*.js")) +
        list(ROOT.glob("extension/**/*.js"))
    )
    errors = []
    for js_file in js_files:
        rel_path = js_file.relative_to(ROOT)
        res = subprocess.run(["node", "--check", str(js_file)], capture_output=True, text=True)
        if res.returncode != 0:
            errors.append((str(rel_path), res.stderr or res.stdout))

    print(f"Scanned {len(js_files)} JS files.")
    if errors:
        print(f"[FAIL] Found {len(errors)} JS syntax error(s):")
        for path, err in errors:
            print(f"\n>> {path}:\n{err.strip()}")
        return False
    else:
        print("[PASS] All standalone JS files passed node --check without errors.")
        return True

def check_python_files():
    print("\n--- [3] Checking Python Files via py_compile ---")
    py_files = (
        list(ROOT.glob("backend/**/*.py")) +
        list(ROOT.glob("extension/**/*.py")) +
        list(ROOT.glob("tests/**/*.py")) +
        list(ROOT.glob("scratch/*.py"))
    )
    errors = []
    for py_file in py_files:
        rel_path = py_file.relative_to(ROOT)
        try:
            py_compile.compile(str(py_file), doraise=True)
        except py_compile.PyCompileError as e:
            errors.append((str(rel_path), str(e)))

    print(f"Scanned {len(py_files)} Python files.")
    if errors:
        print(f"[FAIL] Found {len(errors)} Python compile error(s):")
        for path, err in errors:
            print(f"\n>> {path}:\n{err.strip()}")
        return False
    else:
        print("[PASS] All Python files passed py_compile without errors.")
        return True

def check_css_files():
    print("\n--- [4] Checking CSS Files for Balanced Braces ---")
    css_files = (
        list(ROOT.glob("backend/static/**/*.css")) +
        list(ROOT.glob("extension/**/*.css"))
    )
    errors = []
    for css_file in css_files:
        rel_path = css_file.relative_to(ROOT)
        text = css_file.read_text(encoding="utf-8", errors="replace")
        
        # Remove comments and strings before counting braces
        clean = re.sub(r'/\*.*?\*/', '', text, flags=re.DOTALL)
        clean = re.sub(r'"(?:\\.|[^"\\])*"', '', clean)
        clean = re.sub(r"'(?:\\.|[^'\\])*'", '', clean)
        
        open_c = clean.count('{')
        close_c = clean.count('}')
        if open_c != close_c:
            errors.append((str(rel_path), f"Mismatched braces: {open_c} '{{' vs {close_c} '}}'"))

    print(f"Scanned {len(css_files)} CSS files.")
    if errors:
        print(f"[FAIL] Found {len(errors)} CSS error(s):")
        for path, err in errors:
            print(f">> {path}: {err}")
        return False
    else:
        print("[PASS] All CSS files have balanced braces.")
        return True

def check_json_files():
    print("\n--- [5] Checking JSON Files Parsing ---")
    json_files = [
        p for p in ROOT.rglob("*.json")
        if not any(part.startswith(".") or part in ("__pycache__", "node_modules", ".venv", "scratch") for part in p.parts)
    ]
    errors = []
    for json_file in json_files:
        rel_path = json_file.relative_to(ROOT)
        try:
            with open(json_file, "r", encoding="utf-8-sig") as f:
                json.load(f)
        except Exception as e:
            errors.append((str(rel_path), str(e)))

    print(f"Scanned {len(json_files)} project JSON files.")
    if errors:
        print(f"[FAIL] Found {len(errors)} JSON error(s):")
        for path, err in errors:
            print(f">> {path}: {err}")
        return False
    else:
        print("[PASS] All project JSON files parsed successfully.")
        return True

def check_protected_hashes():
    print("\n--- [6] Checking 5 Protected Baseline Hashes ---")
    import hashlib
    expected = {
        "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
        "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
        "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
        "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
        "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca"
    }
    all_match = True
    for path, exp in expected.items():
        p = ROOT / path
        if not p.exists():
            print(f"  [FAIL] {path} missing!")
            all_match = False
            continue
        actual = hashlib.sha256(p.read_bytes()).hexdigest()
        match = (actual == exp)
        print(f"  {path}: {'MATCH' if match else 'FAIL'}")
        if not match:
            all_match = False
    return all_match

if __name__ == "__main__":
    p1 = check_html_inline_scripts()
    p2 = check_standalone_js()
    p3 = check_python_files()
    p4 = check_css_files()
    p5 = check_json_files()
    p6 = check_protected_hashes()

    print("\n============================================================")
    if all([p1, p2, p3, p4, p5, p6]):
        print("ALL AUDIT CHECKS PASSED (0 ERRORS)")
        print("============================================================")
        sys.exit(0)
    else:
        print("AUDIT FAILED WITH ERRORS")
        print("============================================================")
        sys.exit(1)
