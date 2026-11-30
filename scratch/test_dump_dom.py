import subprocess
import os

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
if not os.path.exists(CHROME_PATH):
    CHROME_PATH = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

test_html = os.path.abspath("scratch/mini_test.html")
with open(test_html, "w", encoding="utf-8") as f:
    f.write("""<!DOCTYPE html>
<html>
<head><title>Test</title></head>
<body>
<div id="output">Initial</div>
<script>
  document.getElementById("output").textContent = "Script Ran Successfully!";
</script>
</body>
</html>
""")

cmd = [
    CHROME_PATH,
    "--headless=new",
    "--disable-gpu",
    "--no-sandbox",
    "--dump-dom",
    f"file:///{test_html.replace(os.sep, '/')}"
]
proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
print("Return code:", proc.returncode)
print("Output:", proc.stdout[:300])

