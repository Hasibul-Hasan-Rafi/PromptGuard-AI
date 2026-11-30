import subprocess
import time
import urllib.request
import os
import sys

PORT = 8097
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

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
                    break
        except Exception:
            time.sleep(0.4)

    out_path = os.path.abspath("docs/screenshots/doc_defense_center_overview.png")
    launcher_file = os.path.abspath("scratch/shot_launcher_overview.html")
    cmd = [
        CHROME_PATH,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--window-size=1400,1000",
        f"--screenshot={out_path}",
        f"file:///{launcher_file.replace(os.sep, '/')}"
    ]
    time.sleep(2.0)
    subprocess.run(cmd, capture_output=True, timeout=15)
    print(f"Captured doc_defense_center_overview.png: exists={os.path.exists(out_path)}, size={os.path.getsize(out_path) if os.path.exists(out_path) else 0}")
finally:
    server_proc.terminate()

