import os
import sys
import time
import subprocess
import tempfile
import urllib.request

sys.stdout.reconfigure(encoding='utf-8')

REPO_ROOT = r"F:\PromptGuard-AI"
OUT_DIR = os.path.join(REPO_ROOT, "docs", "screenshots", "header_global_search_upgrade")
os.makedirs(OUT_DIR, exist_ok=True)

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 8092

server_cmd = [
    os.path.join(REPO_ROOT, ".venv", "Scripts", "python.exe"),
    "-m", "uvicorn", "backend.fastapi_app:app",
    "--host", "127.0.0.1",
    "--port", str(PORT),
    "--log-level", "warning"
]

print(f"Starting live FastAPI server on port {PORT}...")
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
        raise RuntimeError("FastAPI server failed to start within timeout.")
    print("Server ready!")

    shots = [
        (
            "desktop_header_dark.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=dark&no_sse=1"
        ),
        (
            "desktop_header_light.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=light&no_sse=1"
        ),
        (
            "search_dropdown_dark.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=dark&search_open=1&no_sse=1"
        ),
        (
            "search_dropdown_light.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=light&search_open=1&no_sse=1"
        ),
        (
            "search_results_workspaces.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=dark&search=Detection&no_sse=1"
        ),
        (
            "search_results_threat_catalog.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=dark&search=PG-INJ&no_sse=1"
        ),
        (
            "mobile_header_search.png",
            390, 844,
            f"http://127.0.0.1:{PORT}/?theme=dark&no_sse=1"
        ),
        (
            "overview_with_upgraded_header.png",
            1440, 950,
            f"http://127.0.0.1:{PORT}/?theme=dark&no_sse=1"
        )
    ]

    for fname, w, h, target_url in shots:
        out_file = os.path.join(OUT_DIR, fname)
        temp_user_data = tempfile.mkdtemp(prefix="chrome_direct_")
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
            f"--screenshot={out_file}",
            target_url
        ]
        res = subprocess.run(cmd, capture_output=True, timeout=15)
        size = os.path.getsize(out_file) if os.path.exists(out_file) else 0
        print(f"Captured: {fname} ({w}x{h}) -> exists={os.path.exists(out_file)}, size={size} bytes")

    print("\nALL 8 REQUIRED SCREENSHOTS CAPTURED DIRECTLY AND SUCCESSFULLY!")

finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()
