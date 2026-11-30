from pathlib import Path
import re

INDEX_HTML_PATH = Path("backend/templates/index.html")

def verify_ui_viewports_and_themes():
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    
    print("=== PROMPTGUARD-AI UI/UX VERIFICATION ===")

    # 1. Zero horizontal overflow rules
    assert "overflow-x: hidden" in content, "Missing overflow-x: hidden in CSS!"
    shell_match = re.search(r'\.shell\s*\{[^}]*?height:\s*100vh;\s*width:\s*100vw;\s*margin:\s*0;\s*padding:\s*0;\s*overflow:\s*hidden;', content)
    assert shell_match, "Shell is not locked to 100vh/100vw viewport!"
    print("PASS: Root viewport locking (100vh/100vw) and overflow-x: hidden verified.")

    # 2. Fixed 270px Sidebar
    sidebar_match = re.search(r'\.sidebar\s*\{[^}]*?flex:\s*0\s*0\s*270px;\s*width:\s*270px;\s*height:\s*100vh;', content)
    assert sidebar_match, "Sidebar is not configured with fixed 270px rigid width!"
    print("PASS: Sidebar rigid 270px width and 100vh viewport height verified.")

    # 3. Pinned Topbar
    topbar_match = re.search(r'\.topbar\s*\{[^}]*?position:\s*sticky;\s*top:\s*0;', content)
    assert topbar_match, "Topbar is not sticky pinned!"
    print("PASS: Topbar sticky pinned at top of main dashboard stage.")

    # 4. Check all 14 workspaces have panels and tabs
    workspaces = [
        ("panel-overview", "tab-overview", "Overview"),
        ("panel-detection", "tab-detection", "Detection Center"),
        ("panel-context", "tab-context", "Context Scanner"),
        ("panel-deep", "tab-deep", "Deep Analysis"),
        ("panel-defense", "tab-defense", "Defense Center"),
        ("panel-defense-lab", "tab-defense-lab", "Defense Lab"),
        ("panel-catalog", "tab-catalog", "Threat Catalog"),
        ("panel-xai", "tab-xai", "XAI Studio"),
        ("panel-auditor", "tab-auditor", "Prompt Auditor"),
        ("panel-soc", "tab-soc", "SOC Monitoring"),
        ("panel-ir", "tab-ir", "Incident Response"),
        ("panel-feedback", "tab-feedback", "Feedback & Review"),
        ("panel-governance", "tab-governance", "Model Vault"),
        ("panel-reports", "tab-reports", "Reports & Export"),
    ]
    for pid, tid, name in workspaces:
        assert f'id="{pid}"' in content, f"Missing panel: {pid}"
        assert f'id="{tid}"' in content, f"Missing tab: {tid}"
    print(f"PASS: All {len(workspaces)} workspaces and tabs present with correct IDs.")

    # 5. Check ECG Heartbeat monitor elements
    assert 'id="overview-ecg-canvas"' in content, "Missing overview ECG canvas!"
    assert 'id="soc-ecg-canvas"' in content, "Missing SOC ECG canvas!"
    assert "initTelemetryHeartbeat" in content, "Missing ECG telemetry animation engine!"
    print("PASS: Dual-zone ECG heartbeat telemetry waveform monitors present.")

    # 6. Check 4-Stage Forensic Visualizer in Deep Analysis
    assert 'id="forensic-stage-1"' in content, "Missing Forensic Stage 1!"
    assert 'id="forensic-stage-2"' in content, "Missing Forensic Stage 2!"
    assert 'id="forensic-stage-3"' in content, "Missing Forensic Stage 3!"
    assert 'id="forensic-stage-4"' in content, "Missing Forensic Stage 4!"
    assert 'id="deep-family-dist-bars"' in content, "Missing Attack Family Distribution Bars!"
    assert 'id="deep-evidence-code-block"' in content, "Missing Evidence Monospace Code Block!"
    print("PASS: 4-Stage Forensic Pipeline Visualizer & Attack Family Distribution verified.")

    # 7. Check Theme System and persistence
    assert 'localStorage.getItem("pg_theme")' in content, "Missing pg_theme storage read!"
    assert 'localStorage.setItem("pg_theme"' in content, "Missing pg_theme storage write!"
    assert '--bg: #080C14;' in content, "Dark theme obsidian canvas #080C14 verified."
    assert '--bg: #f8fafc;' in content.lower(), "Light theme platinum canvas #F8FAFC verified."
    print("PASS: Executive Color System & Theme Toggle (Dark & Light) verified.")

    # 8. Check Defense Lab KPI clean formatting
    assert '--%' not in content, "Found unexpected '--%' string in template!"
    assert '- %' not in content, "Found unexpected '- %' string in template!"
    print("PASS: Zero missing metric artifact strings ('--%', '- %') verified.")

if __name__ == "__main__":
    verify_ui_viewports_and_themes()

