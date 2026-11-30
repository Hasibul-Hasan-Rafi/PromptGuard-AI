import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path

INDEX_HTML_PATH = Path("backend/templates/index.html")

def verify_html():
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    
    # 1. Zero innerHTML
    no_comments = re.sub(r'<!--.*?-->', '', content, flags=re.DOTALL)
    no_comments = re.sub(r'/\*.*?\*/', '', no_comments, flags=re.DOTALL)
    no_comments = re.sub(r'//.*$', '', no_comments, flags=re.MULTILINE)
    assert ".innerHTML" not in no_comments, "Found forbidden .innerHTML!"
    assert "dangerouslySetInnerHTML" not in no_comments, "Found dangerouslySetInnerHTML!"
    print("PASS: Zero innerHTML verified.")

    # 2. Duplicate element IDs
    all_ids = re.findall(r'\bid=["\']([^"\']+)["\']', content)
    counts = Counter(all_ids)
    duplicates = {k: v for k, v in counts.items() if v > 1}
    assert len(duplicates) == 0, f"Found duplicate IDs: {duplicates}"
    print(f"PASS: Unique element IDs ({len(all_ids)} elements verified).")

    # 3. Required IDs from test_header_and_search.py
    required_ids = [
        "topbar-title", "topbar-subtitle", "topbar-breadcrumb-group",
        "topbar-breadcrumb-current", "global-search-container", "global-search-bar",
        "global-search-input", "search-clear-btn", "search-kbd-shortcut",
        "global-search-dropdown", "topbar-pipeline-status", "topbar-ir-badge",
        "topbar-ir-count", "theme-toggle-btn", "theme-icon", "theme-text", "message",
        "threat-gauge-card", "threat-gauge-svg", "threat-gauge-needle-group",
        "threat-gauge-score-val", "threat-gauge-tier-badge", "threat-gauge-note", "threat-gauge-category",
        "panel-overview", "panel-detection", "panel-context", "panel-deep",
        "panel-defense", "panel-defense-lab", "panel-catalog", "panel-xai",
        "panel-auditor", "panel-soc", "panel-ir", "panel-feedback",
        "panel-governance", "panel-reports",
        "tab-overview", "tab-detection", "tab-context", "tab-deep",
        "tab-defense", "tab-defense-lab", "tab-catalog", "tab-xai",
        "tab-auditor", "tab-soc", "tab-ir", "tab-feedback",
        "tab-governance", "tab-reports",
        "link-context", "link-auditor", "link-catalog",
        "cat-stat-implemented", "cat-stat-partial", "cat-stat-critical", "cat-stat-families", "cat-search-input",
        "dlab-kpi-block-rate", "dlab-kpi-san-rate", "dlab-kpi-leakage", "dlab-kpi-latency",
        "bench-kpi-precision", "bench-kpi-recall", "bench-kpi-defense-success"
    ]
    for rid in required_ids:
        assert f'id="{rid}"' in content or f"id='{rid}'" in content, f"Missing required ID: {rid}"
    print(f"PASS: All required IDs present ({len(required_ids)} IDs checked).")

    # 4. JS syntax check via Node.js
    start = content.find("<script>")
    end = content.rfind("</script>")
    js_code = content[start + 8 : end]
    node_bin = shutil.which("node")
    if node_bin:
        node_script = "const fs = require('fs'); const vm = require('vm'); const code = fs.readFileSync(0, 'utf8'); new vm.Script(code); console.log('OK');"
        res = subprocess.run(
            [node_bin, "-e", node_script],
            input=js_code,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert res.returncode == 0, f"Node.js parse error: {res.stderr}"
        assert "OK" in res.stdout
        print("PASS: Node.js JavaScript syntax verification passed.")

if __name__ == "__main__":
    verify_html()

