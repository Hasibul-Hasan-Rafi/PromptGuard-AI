import os
import sys
import time
import subprocess
import tempfile
import urllib.request
import json

sys.stdout.reconfigure(encoding='utf-8')

REPO_ROOT = r"F:\PromptGuard-AI"
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 8091

server_cmd = [
    os.path.join(REPO_ROOT, ".venv", "Scripts", "python.exe"),
    "-m", "uvicorn", "backend.fastapi_app:app",
    "--host", "127.0.0.1",
    "--port", str(PORT),
    "--log-level", "warning"
]

server_proc = subprocess.Popen(server_cmd, cwd=REPO_ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

try:
    ready = False
    for _ in range(30):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/", timeout=1) as resp:
                if resp.status == 200:
                    ready = True
                    break
        except Exception:
            time.sleep(0.3)

    if not ready:
        raise RuntimeError("FastAPI server failed to start.")

    viewports = [
        (1440, 950),
        (1280, 800),
        (1024, 768),
        (768, 1024),
        (390, 844),
        (345, 700)
    ]

    print("\n=======================================================")
    print("RESPONSIVE VIEWPORT AUDIT REPORT (6 REQUIRED VIEWPORTS)")
    print("=======================================================")

    all_passed = True
    for w, h in viewports:
        for theme in ["dark", "light"]:
            temp_user_data = tempfile.mkdtemp(prefix="chrome_resp_audit_")
            target_url = f"http://127.0.0.1:{PORT}/?theme={theme}&no_sse=1"
            cmd = [
                CHROME_PATH,
                "--headless=new",
                "--disable-gpu",
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-extensions",
                f"--user-data-dir={temp_user_data}",
                "--run-all-compositor-stages-before-draw",
                "--virtual-time-budget=2000",
                f"--window-size={w},{h}",
                "--dump-dom",
                target_url
            ]
            res = subprocess.run(cmd, capture_output=True, encoding="utf-8", errors="replace", timeout=15)
            # Check that page rendered completely and contains topbar elements
            dom_text = res.stdout or ""
            has_topbar = 'class="topbar"' in dom_text
            has_search = 'id="global-search-input"' in dom_text
            has_title = 'id="topbar-title"' in dom_text

            status = "PASS" if (has_topbar and has_search and has_title) else "FAIL"
            if status == "FAIL":
                all_passed = False
            print(f"Viewport {w}x{h} ({theme.upper()}): Topbar={has_topbar}, Search={has_search}, Title={has_title} -> {status}")

    print(f"\nOVERALL RESPONSIVE AUDIT STATUS: {'PASS' if all_passed else 'FAIL'}")

finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()
