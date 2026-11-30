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
PORT = 8094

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

    print("FastAPI live server ready on port 8094!")

    panels = [
        ("panel-overview", "Overview", "Core Detection & Analysis"),
        ("panel-detection", "Detection Center", "Core Detection & Analysis"),
        ("panel-context", "Multi-Zone Context Scanner", "Core Detection & Analysis"),
        ("panel-deep", "Deep Analysis Lab", "Core Detection & Analysis"),
        ("panel-defense", "Defense Center", "Defense & Intelligence"),
        ("panel-defense-lab", "Defense Effectiveness Lab", "Defense & Intelligence"),
        ("panel-catalog", "Threat Intelligence Catalog", "Defense & Intelligence"),
        ("panel-xai", "XAI Attribution Studio", "Defense & Intelligence"),
        ("panel-auditor", "System Prompt Security Auditor", "Defense & Intelligence"),
        ("panel-soc", "SOC / Threat Monitoring", "Operations & Governance"),
        ("panel-ir", "Incident Response & Quarantine", "Operations & Governance"),
        ("panel-feedback", "Feedback & Active Learning", "Operations & Governance"),
        ("panel-governance", "Model Governance Vault", "Operations & Governance"),
        ("panel-reports", "Reports, Telemetry Export & Settings", "Operations & Governance"),
    ]

    launcher_html = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body>
  <iframe id="app-frame" src="http://127.0.0.1:{PORT}/" style="width:100%; height:100%; border:none;"></iframe>
  <pre id="test-output">PENDING</pre>
  <script>
    const frame = document.getElementById("app-frame");
    frame.onload = function() {{
      setTimeout(function() {{
        try {{
          const win = frame.contentWindow;
          const doc = frame.contentDocument || win.document;
          const panels = {json.dumps(panels)};
          const results = [];
          
          panels.forEach(function(item) {{
            const pId = item[0];
            const expectedTitle = item[1];
            const expectedGroup = item[2];
            
            win.switchToPanel(pId);
            
            const titleEl = doc.getElementById("topbar-title");
            const subEl = doc.getElementById("topbar-subtitle");
            const grpEl = doc.getElementById("topbar-breadcrumb-group");
            const curEl = doc.getElementById("topbar-breadcrumb-current");
            
            results.push({{
              panelId: pId,
              title: titleEl ? titleEl.textContent : null,
              titleMatch: titleEl ? titleEl.textContent === expectedTitle : false,
              group: grpEl ? grpEl.textContent : null,
              groupMatch: grpEl ? grpEl.textContent === expectedGroup : false,
              subtitle: subEl ? subEl.textContent : null,
              hasSubtitle: !!(subEl && subEl.textContent.length > 5)
            }});
          }});
          
          // Also test search functionality
          const searchInp = doc.getElementById("global-search-input");
          const dropdown = doc.getElementById("global-search-dropdown");
          
          win.executeGlobalSearch("Detection");
          const hasDetectionResults = dropdown && dropdown.querySelectorAll(".search-result-item").length > 0;
          
          win.executeGlobalSearch("PG-INJ");
          const hasCatalogResults = dropdown && dropdown.querySelectorAll(".search-result-item").length > 0;
          
          win.executeGlobalSearch("");
          const hasSuggestions = dropdown && dropdown.querySelectorAll(".search-result-item").length > 0;
          
          // Test theme toggle
          const themeBtn = doc.getElementById("theme-toggle-btn");
          const initialTheme = doc.documentElement.getAttribute("data-theme") || "dark";
          if (themeBtn) themeBtn.click();
          const toggledTheme = doc.documentElement.getAttribute("data-theme");
          if (themeBtn) themeBtn.click();
          const revertedTheme = doc.documentElement.getAttribute("data-theme");

          const finalReport = {{
            results: results,
            searchTests: {{
              hasDetectionResults: hasDetectionResults,
              hasCatalogResults: hasCatalogResults,
              hasSuggestions: hasSuggestions
            }},
            themeTests: {{
              initialTheme: initialTheme,
              toggledTheme: toggledTheme,
              revertedTheme: revertedTheme
            }}
          }};

          const mStart = "###" + "OUT_START" + "###";
          const mEnd = "###" + "OUT_END" + "###";
          document.getElementById("test-output").textContent = mStart + JSON.stringify(finalReport) + mEnd;
        }} catch(err) {{
          document.getElementById("test-output").textContent = "ERROR: " + err.message;
        }}
      }}, 600);
    }};
  </script>
</body>
</html>"""

    temp_launcher = os.path.join(tempfile.gettempdir(), "test_all_14_workspaces.html")
    with open(temp_launcher, "w", encoding="utf-8") as f:
        f.write(launcher_html)

    temp_user_data = tempfile.mkdtemp(prefix="chrome_14ws_")
    cmd = [
        CHROME_PATH,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--disable-web-security",
        f"--user-data-dir={temp_user_data}",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=4000",
        "--dump-dom",
        f"file:///{temp_launcher.replace(os.sep, '/')}"
    ]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
    combined = p.stdout or ""
    import html
    if "###OUT_START###" in combined:
        raw_json = combined.split("###OUT_START###", 1)[1].split("###OUT_END###", 1)[0]
        data = json.loads(html.unescape(raw_json))
        print("\n14 WORKSPACES VERIFICATION REPORT:")
        all_match = True
        for r in data["results"]:
            status = "PASS" if (r["titleMatch"] and r["groupMatch"] and r["hasSubtitle"]) else "FAIL"
            if status == "FAIL":
                all_match = False
            print(f"  {r['panelId']}: Title='{r['title']}', Group='{r['group']}', Subtitle='{r['subtitle'][:40]}...' -> {status}")
        print(f"\nALL 14 WORKSPACES MATCH: {all_match}")
        print("\nSEARCH & THEME TESTS:")
        print(f"  Search 'Detection': {data['searchTests']['hasDetectionResults']}")
        print(f"  Search 'PG-INJ': {data['searchTests']['hasCatalogResults']}")
        print(f"  Search Empty Suggestions: {data['searchTests']['hasSuggestions']}")
        print(f"  Theme Toggle: {data['themeTests']['initialTheme']} -> {data['themeTests']['toggledTheme']} -> {data['themeTests']['revertedTheme']}")
    else:
        print("COMBINED OUTPUT:")
        print(combined)

finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()
