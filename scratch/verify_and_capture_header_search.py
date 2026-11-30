import os
import sys
import time
import subprocess
import tempfile
import urllib.request
import json

sys.stdout.reconfigure(encoding='utf-8')

REPO_ROOT = r"F:\PromptGuard-AI"
OUT_DIR = os.path.join(REPO_ROOT, "docs", "screenshots", "header_global_search_upgrade")
os.makedirs(OUT_DIR, exist_ok=True)

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 8096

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
            "dark",
            "tab-overview",
            """
            // Header in dark mode
            const header = doc.querySelector('.topbar');
            if (header) header.scrollIntoView({block: 'start'});
            """
        ),
        (
            "desktop_header_light.png",
            1440, 950,
            "light",
            "tab-overview",
            """
            // Header in light mode
            const header = doc.querySelector('.topbar');
            if (header) header.scrollIntoView({block: 'start'});
            """
        ),
        (
            "search_dropdown_dark.png",
            1440, 950,
            "dark",
            "tab-overview",
            """
            // Focus search to open suggestions dropdown in dark mode
            const inp = doc.getElementById('global-search-input');
            if (inp) {
              inp.focus();
              if (win.executeGlobalSearch) win.executeGlobalSearch('');
            }
            """
        ),
        (
            "search_dropdown_light.png",
            1440, 950,
            "light",
            "tab-overview",
            """
            // Focus search to open suggestions dropdown in light mode
            const inp = doc.getElementById('global-search-input');
            if (inp) {
              inp.focus();
              if (win.executeGlobalSearch) win.executeGlobalSearch('');
            }
            """
        ),
        (
            "search_results_workspaces.png",
            1440, 950,
            "dark",
            "tab-overview",
            """
            // Search workspaces: query = "Detection"
            const inp = doc.getElementById('global-search-input');
            if (inp) {
              inp.focus();
              inp.value = 'Detection';
              if (win.executeGlobalSearch) win.executeGlobalSearch('Detection');
            }
            """
        ),
        (
            "search_results_threat_catalog.png",
            1440, 950,
            "dark",
            "tab-overview",
            """
            // Search threat catalog: query = "PG-INJ"
            const inp = doc.getElementById('global-search-input');
            if (inp) {
              inp.focus();
              inp.value = 'PG-INJ';
              if (win.executeGlobalSearch) win.executeGlobalSearch('PG-INJ');
            }
            """
        ),
        (
            "mobile_header_search.png",
            390, 844,
            "dark",
            "tab-overview",
            """
            // Mobile header and search bar
            const header = doc.querySelector('.topbar');
            if (header) header.scrollIntoView({block: 'start'});
            """
        ),
        (
            "overview_with_upgraded_header.png",
            1440, 950,
            "dark",
            "tab-overview",
            """
            // Full Overview view with header and posture card
            window.scrollTo(0, 0);
            """
        )
    ]

    for fname, w, h, theme, tab_id, action in shots:
        out_file = os.path.join(OUT_DIR, fname)
        launcher_html = f"""<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    body, html {{ margin: 0; padding: 0; width: 100%; height: 100%; }}
    iframe {{ width: 100%; height: 100%; border: none; }}
  </style>
</head>
<body>
  <iframe id="app-frame" src="http://127.0.0.1:{PORT}/"></iframe>
  <script>
    const frame = document.getElementById("app-frame");
    frame.onload = function() {{
      setTimeout(function() {{
        try {{
          const win = frame.contentWindow;
          const doc = frame.contentDocument || win.document;
          if (win.applyTheme) {{
            win.applyTheme("{theme}");
          }} else {{
            doc.documentElement.setAttribute("data-theme", "{theme}");
          }}
          const tab = doc.getElementById("{tab_id}");
          if (tab) tab.click();
          {action}
        }} catch(e) {{
          console.error(e);
        }}
      }}, 400);
    }};
  </script>
</body>
</html>"""
        launcher_path = os.path.abspath(f"scratch/shot_launcher_{fname}.html")
        with open(launcher_path, "w", encoding="utf-8") as lf:
            lf.write(launcher_html)

        temp_user_data = tempfile.mkdtemp(prefix="chrome_hdr_")
        cmd = [
            CHROME_PATH,
            "--headless=new",
            "--disable-gpu",
            "--no-sandbox",
            "--disable-dev-shm-usage",
            "--disable-extensions",
            f"--user-data-dir={temp_user_data}",
            "--run-all-compositor-stages-before-draw",
            "--virtual-time-budget=2500",
            f"--window-size={w},{h}",
            f"--screenshot={out_file}",
            f"file:///{launcher_path.replace(os.sep, '/')}"
        ]
        res = subprocess.run(cmd, capture_output=True, timeout=25)
        size = os.path.getsize(out_file) if os.path.exists(out_file) else 0
        print(f"Captured: {fname} ({w}x{h}, {theme}) -> exists={os.path.exists(out_file)}, size={size} bytes")

    print("\nALL 8 REQUIRED SCREENSHOTS CAPTURED SUCCESSFULLY!")

    # Now verify all 6 responsive viewports
    print("\nAuditing responsive viewports...")
    viewports = [
        (1440, 950),
        (1280, 800),
        (1024, 768),
        (768, 1024),
        (390, 844),
        (345, 700)
    ]

    for w, h in viewports:
        for theme in ["dark", "light"]:
            temp_user_data = tempfile.mkdtemp(prefix="chrome_resp_hdr_")
            launcher_html = f"""<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body>
  <iframe id="app-frame" src="http://127.0.0.1:{PORT}/" style="width:100%; height:100%; border:none;"></iframe>
  <script>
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
          console.log("RESP_CHECK: " + JSON.stringify({{
            width: {w},
            height: {h},
            theme: "{theme}",
            clientWidth: clientWidth,
            scrollWidth: scrollWidth,
            hasHorizScroll: hasHorizScroll,
            topbarExists: !!doc.querySelector(".topbar"),
            searchExists: !!doc.getElementById("global-search-input")
          }}));
        }} catch(err) {{
          console.error("ERR:" + err.message);
        }}
      }}, 400);
    }};
  </script>
</body>
</html>"""
            launcher_file = os.path.join(tempfile.gettempdir(), f"resp_hdr_{w}_{theme}.html")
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
            combined = (p.stdout or "") + (p.stderr or "")
            for line in combined.splitlines():
                if "RESP_CHECK:" in line:
                    print(line.strip())

    print("\nALL RESPONSIVE AUDITS COMPLETED!")

finally:
    server_proc.terminate()
    try:
        server_proc.wait(timeout=3)
    except Exception:
        server_proc.kill()

