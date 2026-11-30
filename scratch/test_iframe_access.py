import subprocess
import time
import os
import sys

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
if not os.path.exists(CHROME_PATH):
    CHROME_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

user_data = os.path.abspath("scratch/chrome_test_profile")
os.makedirs(user_data, exist_ok=True)

harness_html = os.path.abspath("scratch/test_iframe_access.html")
with open(harness_html, "w", encoding="utf-8") as f:
    f.write("""<!DOCTYPE html>
<html>
<body>
  <div id="result">WAITING</div>
  <iframe id="frame" src="https://example.com" style="display:none;"></iframe>
  <script>
    const f = document.getElementById("frame");
    f.onload = function() {
      try {
        const title = f.contentDocument.title;
        document.getElementById("result").textContent = "SUCCESS: " + title;
      } catch (e) {
        document.getElementById("result").textContent = "FAILED: " + e.message;
      }
    };
  </script>
</body>
</html>""")

cmd = [
    CHROME_PATH,
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--disable-web-security",
    f"--user-data-dir={user_data}",
    "--dump-dom",
    f"file:///{harness_html.replace(os.sep, '/')}"
]
# Let's run and see
res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
print("Output snippet:", [l for l in res.stdout.splitlines() if "result" in l])

