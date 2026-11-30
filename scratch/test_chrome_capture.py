import subprocess
import time
import urllib.request
import os
import sys

PORT = 8098
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
if not os.path.exists(CHROME_PATH):
    CHROME_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

os.makedirs("scratch", exist_ok=True)

server_proc = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "backend.fastapi_app:app", "--host", "127.0.0.1", "--port", str(PORT)],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True
)

try:
    for i in range(25):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/ready", timeout=1) as resp:
                if resp.status == 200:
                    print(f"Server ready after {i*0.4:.1f}s!")
                    break
        except Exception:
            time.sleep(0.4)

    out_path = os.path.abspath("scratch/test_capture.png")
    cmd = [
        CHROME_PATH,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--window-size=1440,900",
        f"--screenshot={out_path}",
        f"http://127.0.0.1:{PORT}/"
    ]
    res = subprocess.run(cmd, capture_output=True, timeout=15)
    print(f"Captured: {out_path}, exists: {os.path.exists(out_path)}, size: {os.path.getsize(out_path) if os.path.exists(out_path) else 0}")
finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()

