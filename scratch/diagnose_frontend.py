import subprocess
import time
import urllib.request
import os
import sys

PORT = 8099
CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
if not os.path.exists(CHROME_PATH):
    CHROME_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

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
                    print(f"FastAPI server ready after {i*0.4:.1f}s!")
                    break
        except Exception:
            time.sleep(0.4)

    # Let's inspect console errors by creating an inspector HTML that hooks window.onerror and console.error,
    # or runs a test script directly in headless chrome
    test_html = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body>
  <iframe id="test-frame" src="http://127.0.0.1:{PORT}/" style="width: 1200px; height: 800px;"></iframe>
  <div id="results"></div>
  <script>
    const errors = [];
    window.addEventListener("error", (e) => errors.push(e.message));
    const frame = document.getElementById("test-frame");
    frame.onload = function() {{
      const win = frame.contentWindow;
      const doc = frame.contentDocument;
      
      const res = {{
        errors: [],
        buttonChecks: {{}}
      }};

      win.addEventListener("error", (e) => res.errors.push(e.message + " at " + e.filename + ":" + e.lineno));

      // Test all 45 buttons
      const btnIds = [
        "tab-overview", "tab-detection", "tab-defense", "tab-deep", "tab-soc",
        "tab-feedback", "tab-context", "tab-auditor", "tab-catalog",
        "start-analysis", "link-detection", "link-defense", "link-deep",
        "link-soc", "link-feedback", "link-context", "link-auditor", "link-catalog",
        "analyze", "clear",
        "btn-deep-activity-24h", "btn-deep-activity-7d", "btn-deep-activity-30d", "btn-deep-activity-custom",
        "btn-activity-24h", "btn-activity-7d", "btn-activity-30d", "btn-activity-custom",
        "btn-refresh-threats", "btn-threat-prev", "btn-threat-next",
        "btn-submit-feedback", "btn-refresh-candidates",
        "ctx-scan-btn", "ctx-clear-btn", "ctx-sample-attack-btn", "ctx-sample-clean-btn",
        "aud-submit-btn", "aud-clear-btn", "aud-sample-vuln-btn", "aud-sample-hardened-btn",
        "cat-reset-btn", "btn-close-modal", "btn-modal-feedback", "btn-modal-close"
      ];

      btnIds.forEach(id => {{
        const b = doc.getElementById(id);
        if (!b) {{
          res.buttonChecks[id] = "MISSING IN DOM";
        }} else {{
          try {{
            b.click();
            res.buttonChecks[id] = "CLICK_OK";
          }} catch (err) {{
            res.buttonChecks[id] = "CLICK_ERROR: " + err.message;
          }}
        }}
      }});

      document.getElementById("results").textContent = JSON.stringify(res, null, 2);
      window.testDone = true;
    }};
  </script>
</body>
</html>
"""
    test_path = os.path.abspath("scratch/diagnose_frontend.html")
    with open(test_path, "w", encoding="utf-8") as f:
        f.write(test_html)

    # Run Chrome and dump DOM or run via node / python
    print("Test page written to", test_path)
finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=2)
    except Exception:
        server_proc.kill()

