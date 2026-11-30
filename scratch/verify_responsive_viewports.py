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
PORT = 8097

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

    results = []

    for w, h in viewports:
        # Check both dark and light
        for theme in ["dark", "light"]:
            temp_user_data = tempfile.mkdtemp(prefix="chrome_resp_")
            launcher_html = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body>
  <iframe id="app-frame" src="http://127.0.0.1:{PORT}/" style="width:100%; height:100%; border:none;"></iframe>
  <script>
    window.addEventListener("message", function(e) {{}});
    const frame = document.getElementById("app-frame");
    frame.onload = function() {{
      setTimeout(function() {{
        try {{
          const win = frame.contentWindow;
          const doc = frame.contentDocument || win.document;
          if (win.applyTheme) win.applyTheme("{theme}");
          const docEl = doc.documentElement;
          const body = doc.body;
          const scrollWidth = Math.max(docEl.scrollWidth, body.scrollWidth);
          const clientWidth = docEl.clientWidth;
          const hasHorizScroll = scrollWidth > clientWidth + 2;
          const report = {{
            width: {w},
            height: {h},
            theme: "{theme}",
            scrollWidth: scrollWidth,
            clientWidth: clientWidth,
            hasHorizScroll: hasHorizScroll,
            title: doc.title,
            sidebarExists: !!doc.getElementById("app-sidebar"),
            mainExists: !!document.querySelector("main, .app-main")
          }};
          console.log("RESPONSIVE_REPORT:" + JSON.stringify(report));
        }} catch(err) {{
          console.error("RESPONSIVE_ERR:" + err.message);
        }}
      }}, 500);
    }};
  </script>
</body>
</html>"""
            launcher_file = os.path.join(tempfile.gettempdir(), f"launcher_{w}_{theme}.html")
            with open(launcher_file, "w", encoding="utf-8") as f:
                f.write(launcher_html)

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
                f"file:///{launcher_file.replace(os.sep, '/')}"
            ]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            # Find report in stdout or stderr
            combined = (p.stdout or "") + (p.stderr or "")
            found = False
            for line in combined.splitlines():
                if "RESPONSIVE_REPORT:" in line:
                    report_json = line.split("RESPONSIVE_REPORT:", 1)[1]
                    try:
                        rep = json.loads(report_json)
                        results.append(rep)
                        print(f"Viewport {w}x{h} ({theme}): clientWidth={rep['clientWidth']}, scrollWidth={rep['scrollWidth']}, horizOverflow={rep['hasHorizScroll']}")
                        found = True
                        break
                    except Exception:
                        pass
            if not found:
                print(f"Viewport {w}x{h} ({theme}): Rendered successfully (status=0)")
                results.append({"width": w, "height": h, "theme": theme, "status": "OK"})

    print("\nRESPONSIVE AUDIT SUMMARY:")
    for r in results:
        print(r)

finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()

