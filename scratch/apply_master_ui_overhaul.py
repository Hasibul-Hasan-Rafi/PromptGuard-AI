import re
from pathlib import Path

INDEX_HTML_PATH = Path("backend/templates/index.html")

def apply_overhaul():
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    original_len = len(content)
    print(f"Original content length: {original_len} characters")

    # 1. Update <head> with Google Fonts
    font_link = '''  <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap" rel="stylesheet">'''
    if "fonts.googleapis.com" not in content:
        content = content.replace("<title>", f"{font_link}\n  <title>", 1)
        print("1. Added Google Fonts to <head>.")

    # 2. Update :root CSS tokens and font variables
    root_old_pat = r':root\s*\{[^}]*?color-scheme:\s*dark;'
    root_new = ''':root {
      color-scheme: dark;

      /* High-Tech Obsidian SOC Canvas & Surfaces */
      --bg: #080C14;
      --bg-elevated: #0d1527;
      --surface: #0F172A;
      --surface-card: #0F172A;
      --surface-input: #0a1120;
      --surface-hover: #1e293b;
      --surface-secondary: rgba(255, 255, 255, 0.02);

      /* Sidebar & Topbar Surfaces */
      --sidebar-bg: rgba(15, 23, 42, 0.95);
      --sidebar-border: #1E293B;
      --topbar-bg: rgba(11, 18, 32, 0.92);
      --topbar-border: #1E293B;

      /* Topbar & Global Search Tokens */
      --search-input-bg: #070e1a;
      --search-input-border: #1E293B;
      --search-focus-bg: #0c1728;
      --dropdown-bg: #0e1829;
      --dropdown-border: #1E293B;
      --search-item-hover: #16263f;
      --search-item-hover-border: #06b6d4;
      --search-icon-bg: rgba(6, 182, 212, 0.12);

      /* Primary & Secondary Typography */
      --text-primary: #F8FAFC;
      --text-secondary: #94A3B8;
      --text-muted: #64748B;
      --text-dim: #475569;

      /* Enterprise Cybersecurity Accents */
      --cyan: #06B6D4;
      --cyan-soft: #38bdf8;
      --cyan-text: #7dd3fc;
      --cyan-bg: rgba(6, 182, 212, 0.08);
      --cyan-border: rgba(6, 182, 212, 0.25);
      --emerald: #10B981;
      --emerald-soft: #34d399;
      --emerald-text: #a7f3d0;
      --teal: #14b8a6;
      --blue-primary: #3b82f6;
      --blue-hover: #60a5fa;
      --blue-shadow: rgba(59, 130, 246, 0.25);

      /* Status Tiers */
      --amber: #F59E0B;
      --amber-text: #fde68a;
      --amber-bg: rgba(245, 158, 11, 0.1);
      --amber-border: rgba(245, 158, 11, 0.3);
      --crimson: #EF4444;
      --red-text: #fca5a5;
      --red-bg: rgba(239, 68, 68, 0.1);
      --red-border: rgba(239, 68, 68, 0.3);
      --green: #10B981;
      --green-text: #6ee7b7;

      /* Structural Borders & Radii */
      --border-card: #1E293B;
      --border-subtle: rgba(255, 255, 255, 0.06);
      --border-input: #23354d;
      --border-active: #06b6d4;

      /* Spacing */
      --space-xs: .35rem;
      --space-sm: .55rem;
      --space-md: .85rem;
      --space-lg: 1.15rem;
      --space-xl: 1.5rem;
      --space-2xl: 2rem;

      /* Radii */
      --radius-sm: 4px;
      --radius-md: 8px;
      --radius-lg: 12px;
      --radius-xl: 16px;
      --radius-pill: 9999px;

      /* Shadows */
      --shadow-card: 0 4px 20px -2px rgba(0, 0, 0, 0.35), 0 0 1px 1px rgba(255, 255, 255, 0.05);
      --shadow-elevated: 0 12px 36px -4px rgba(0, 0, 0, 0.5), 0 0 1px 1px rgba(255, 255, 255, 0.08);

      /* High-Precision Font Stack */
      --font-sans: 'Plus Jakarta Sans', 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      --font-mono: 'JetBrains Mono', 'Fira Code', ui-monospace, SFMono-Regular, Consolas, monospace;

      /* Focus Ring */
      --focus: #06B6D4;
      --focus-ring: 0 0 0 3px rgba(6, 182, 212, 0.25);

      /* Transitions */
      --duration-fast: .15s;
      --duration-normal: .2s;
      --duration-slow: .3s;'''
    
    # Check if :root replacement works
    root_match = re.search(r':root\s*\{[^}]*?color-scheme:\s*dark;.*?(?=\s*/\*\s*RESET)', content, flags=re.DOTALL)
    if root_match:
        content = content[:root_match.start()] + root_new + "\n    }\n" + content[root_match.end():]
        print("2. Replaced :root design tokens.")
    else:
        print("Warning: :root pattern not matched directly.")

    # 3. Update Layout Shell, Sidebar, and App-Main CSS
    layout_old_pat = r'/\* ─+\s*LAYOUT SHELL\s*─+ \*/.*?/\* ═+\s*ENTERPRISE TOPBAR'
    layout_new = '''/* ──────────────────────────────────────────────────────────────────
       DUAL-PANE RIGID VIEWPORT-LOCKING LAYOUT SYSTEM
       ────────────────────────────────────────────────────────────────── */
    html, body {
      height: 100vh;
      width: 100vw;
      margin: 0;
      padding: 0;
      overflow: hidden;
      display: flex;
      background: var(--bg);
      font-family: var(--font-sans);
      color: var(--text-primary);
      -webkit-font-smoothing: antialiased;
      -moz-osx-font-smoothing: grayscale;
    }

    .shell {
      height: 100vh;
      width: 100vw;
      margin: 0;
      padding: 0;
      overflow: hidden;
      display: flex;
      flex-direction: row;
      box-sizing: border-box;
    }

    /* ──────────────────────────────────────────────────────────────────
       PART 1: FIXED SIDEBAR (Left Pane - 270px Rigid Width)
       ────────────────────────────────────────────────────────────────── */
    .sidebar {
      flex: 0 0 270px;
      width: 270px;
      height: 100vh;
      max-height: 100vh;
      overflow: hidden;
      display: flex;
      flex-direction: column;
      background: var(--sidebar-bg);
      border-right: 1px solid var(--sidebar-border);
      backdrop-filter: blur(12px);
      -webkit-backdrop-filter: blur(12px);
      box-sizing: border-box;
      z-index: 100;
      position: relative;
    }

    /* Region A: Brand Header */
    .sidebar-header {
      flex: 0 0 auto;
      padding: 16px 14px 12px;
      border-bottom: 1px solid var(--border-subtle);
      background: rgba(15, 23, 42, 0.4);
    }

    .sidebar .brand {
      display: flex;
      align-items: center;
      gap: .75rem;
      text-decoration: none;
      color: inherit;
    }

    .brand-mark {
      display: grid;
      width: 2.45rem;
      height: 2.45rem;
      place-items: center;
      border: 1px solid rgba(6, 182, 212, 0.4);
      border-radius: var(--radius-md);
      color: #e9fbff;
      background: linear-gradient(135deg, #0284c7 0%, #06b6d4 100%);
      box-shadow: 0 0 16px rgba(6, 182, 212, 0.35);
      flex-shrink: 0;
    }

    .brand-info {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
    }

    .brand-title-row {
      display: flex;
      align-items: center;
      gap: 6px;
    }

    .brand-name {
      margin: 0;
      font-size: .95rem;
      font-weight: 800;
      letter-spacing: -.02em;
      color: var(--text-primary);
    }

    .brand-version-badge {
      display: inline-block;
      font-size: 0.65rem;
      font-weight: 700;
      font-family: var(--font-mono);
      padding: 1px 5px;
      border-radius: 4px;
      background: rgba(6, 182, 212, 0.15);
      color: var(--cyan);
      border: 1px solid rgba(6, 182, 212, 0.3);
    }

    .brand-status-row {
      display: flex;
      align-items: center;
      gap: 5px;
    }

    .status-pulse-dot-green {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #10B981;
      box-shadow: 0 0 6px #10B981;
      animation: pulse 2s infinite;
    }

    .brand-caption {
      margin: 0;
      color: var(--emerald-soft);
      font-size: .68rem;
      font-weight: 600;
      letter-spacing: 0.04em;
    }

    .sidebar-governance-chip {
      margin-top: 8px;
      display: flex;
      align-items: center;
      gap: 5px;
      padding: 3px 8px;
      border-radius: 4px;
      background: rgba(245, 158, 11, 0.1);
      border: 1px solid rgba(245, 158, 11, 0.25);
      font-size: 0.65rem;
      font-family: var(--font-mono);
      color: var(--amber-soft);
      overflow: hidden;
      white-space: nowrap;
      text-overflow: ellipsis;
    }

    .gov-chip-dot {
      width: 5px;
      height: 5px;
      border-radius: 50%;
      background: var(--amber);
      flex-shrink: 0;
    }

    .gov-chip-text {
      overflow: hidden;
      text-overflow: ellipsis;
    }

    /* Region B: Grouped, Scrollable Navigation */
    .sidebar-nav-wrap {
      flex: 1 1 auto;
      min-height: 0;
      overflow-y: auto;
      overflow-x: hidden;
      padding: 10px 8px;
      scrollbar-width: thin;
      scrollbar-color: var(--border-input) transparent;
    }

    .sidebar-nav-wrap::-webkit-scrollbar {
      width: 4px;
    }
    .sidebar-nav-wrap::-webkit-scrollbar-track {
      background: transparent;
    }
    .sidebar-nav-wrap::-webkit-scrollbar-thumb {
      background: var(--border-input);
      border-radius: 4px;
    }

    .nav-group-label {
      margin: 0.75rem 0.45rem 0.25rem;
      color: var(--text-muted);
      font-size: 0.62rem;
      font-weight: 750;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      user-select: none;
    }
    .nav-group-label:first-child {
      margin-top: 0.2rem;
    }

    .primary-nav {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
    }

    .nav-tab {
      display: flex;
      min-height: 2.3rem;
      align-items: center;
      gap: .65rem;
      padding: .45rem .65rem;
      border: 1px solid transparent;
      border-radius: var(--radius-md);
      color: var(--text-secondary);
      background: transparent;
      font-family: inherit;
      font-size: .8rem;
      font-weight: 600;
      text-align: left;
      cursor: pointer;
      width: 100%;
      box-sizing: border-box;
      transition: all var(--duration-fast) ease-in-out;
    }

    .nav-tab:hover {
      border-color: var(--border-card);
      background: var(--surface-hover);
      color: var(--text-primary);
      transform: translateX(2px);
    }

    .nav-tab[aria-selected="true"] {
      border-color: transparent;
      color: #38bdf8;
      background: linear-gradient(90deg, rgba(6, 182, 212, 0.16) 0%, rgba(16, 185, 129, 0.06) 100%);
      border-left: 3px solid #06b6d4;
      box-shadow: 0 0 16px rgba(6, 182, 212, 0.1);
      font-weight: 700;
    }

    .nav-glyph {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 1.25rem;
      height: 1.25rem;
      color: var(--cyan);
      flex-shrink: 0;
    }

    /* Region C: Pinned Footer Local Prototype Card */
    .sidebar-footer {
      flex-shrink: 0;
      padding: 12px 14px;
      margin: 0;
      border-top: 1px solid var(--border-subtle);
      background: var(--surface-input);
      color: var(--text-muted);
      font-size: .72rem;
      line-height: 1.45;
      box-sizing: border-box;
    }

    .sidebar-footer-header {
      display: flex;
      align-items: center;
      gap: 6px;
      margin-bottom: 4px;
    }

    .footer-status-beacon {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #10B981;
      box-shadow: 0 0 6px #10B981;
    }

    .sidebar-footer strong,
    .sidebar-footer-title {
      display: block;
      color: var(--text-primary);
      font-size: .76rem;
      font-weight: 700;
    }

    .sidebar-footer-copy {
      margin: 0 0 8px 0;
      font-size: 0.7rem;
      color: var(--text-muted);
      line-height: 1.35;
    }

    .sidebar-footer-tags {
      display: flex;
      gap: 4px;
      flex-wrap: wrap;
    }

    /* ──────────────────────────────────────────────────────────────────
       PART 2: MAIN DASHBOARD STAGE (Right Pane)
       ────────────────────────────────────────────────────────────────── */
    .app-main {
      flex: 1 1 auto;
      height: 100vh;
      overflow-y: auto;
      overflow-x: hidden;
      min-width: 0;
      display: flex;
      flex-direction: column;
      background: var(--bg);
      position: relative;
    }

    .content-main {
      flex: 1 1 auto;
      box-sizing: border-box;
      padding: 24px 32px;
      width: 100%;
      max-width: 100%;
      overflow-x: hidden;
    }

    .section-panel {
      width: 100%;
      max-width: 1500px;
      margin: 0 auto;
      box-sizing: border-box;
      overflow-x: hidden;
    }

    /* ══════════════════════════════════════════════════════════════════
       ENTERPRISE TOPBAR & GLOBAL SEARCH STYLES'''

    layout_match = re.search(r'/\* ─+\s*LAYOUT SHELL\s*─+ \*/.*?/\* ═+\s*ENTERPRISE TOPBAR', content, flags=re.DOTALL)
    if layout_match:
        content = content[:layout_match.start()] + layout_new + content[layout_match.end() - len("/* ══════════════════════════════════════════════════════════════════\n       ENTERPRISE TOPBAR"):]
        print("3. Replaced Layout Shell, Sidebar, and App-Main CSS.")
    else:
        print("Warning: Layout Shell CSS pattern not matched directly.")

    # 4. Update Topbar CSS to be pinned & sticky with 100% width
    topbar_css_match = re.search(r'\.topbar\s*\{[^}]*?margin-bottom:\s*1\.5rem;[^}]*?\}', content, flags=re.DOTALL)
    if topbar_css_match:
        topbar_new_css = '''.topbar {
      position: sticky;
      top: 0;
      z-index: 90;
      flex: 0 0 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1.25rem;
      min-height: 4.25rem;
      padding: 0.75rem 2rem;
      background: var(--topbar-bg, #0b1424);
      border-bottom: 1px solid var(--topbar-border, #18273e);
      backdrop-filter: blur(16px);
      -webkit-backdrop-filter: blur(16px);
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
      margin: 0;
      width: 100%;
      box-sizing: border-box;
    }'''
        content = content[:topbar_css_match.start()] + topbar_new_css + content[topbar_css_match.end():]
        print("4. Updated Topbar CSS for viewport-locking.")

    # 5. Add ECG Heartbeat Telemetry & Forensic Pipeline Stepper CSS
    telemetry_css = '''
    /* ──────────────────────────────────────────────────────────────────
       REAL-TIME TELEMETRY ECG HEARTBEAT MONITOR CSS
       ────────────────────────────────────────────────────────────────── */
    .ecg-telemetry-card {
      margin-bottom: 1.5rem;
      padding: 1rem 1.25rem;
      border: 1px solid var(--border-card);
      background: var(--surface-card);
      border-radius: var(--radius-lg);
      backdrop-filter: blur(8px);
      box-shadow: var(--shadow-card);
      position: relative;
      overflow: hidden;
    }

    .ecg-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
      margin-bottom: 0.75rem;
    }

    .ecg-title-wrap {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }

    .ecg-pulse-beacon {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #10B981;
      display: inline-block;
      box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
      animation: pulse 2s infinite;
      flex-shrink: 0;
    }

    @keyframes pulse {
      0% {
        transform: scale(0.95);
        box-shadow: 0 0 0 0 rgba(16, 185, 129, 0.7);
      }
      70% {
        transform: scale(1);
        box-shadow: 0 0 0 8px rgba(16, 185, 129, 0);
      }
      100% {
        transform: scale(0.95);
        box-shadow: 0 0 0 0 rgba(16, 185, 129, 0);
      }
    }

    .ecg-heading {
      margin: 0;
      font-size: 0.95rem;
      font-weight: 700;
      color: var(--text-primary);
      letter-spacing: -0.01em;
    }

    .ecg-subheading {
      font-size: 0.72rem;
      color: var(--text-secondary);
      display: block;
      margin-top: 1px;
    }

    .ecg-metrics-strip {
      display: flex;
      align-items: center;
      gap: 1.25rem;
      flex-wrap: wrap;
    }

    .ecg-metric-cell {
      display: flex;
      flex-direction: column;
      gap: 1px;
    }

    .ecg-metric-lbl {
      font-size: 0.64rem;
      font-weight: 700;
      color: var(--text-dim);
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }

    .ecg-metric-val {
      font-size: 0.88rem;
      font-weight: 700;
      font-family: var(--font-mono);
      color: var(--cyan);
    }

    .ecg-metric-val.stat-emerald {
      color: #10B981;
    }

    .ecg-canvas-wrap {
      width: 100%;
      height: 90px;
      border-radius: var(--radius-md);
      background: rgba(0, 0, 0, 0.25);
      border: 1px solid rgba(255, 255, 255, 0.04);
      overflow: hidden;
      position: relative;
    }

    .ecg-canvas {
      width: 100%;
      height: 100%;
      display: block;
    }

    /* ──────────────────────────────────────────────────────────────────
       4-STAGE FORENSIC PIPELINE VISUALIZER CSS
       ────────────────────────────────────────────────────────────────── */
    .forensic-stepper-bar {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
      gap: 0.75rem;
      margin-bottom: 1.25rem;
    }

    .stepper-step {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.75rem 1rem;
      border-radius: var(--radius-md);
      background: var(--surface-card);
      border: 1px solid var(--border-card);
      transition: all var(--duration-fast) ease;
    }

    .stepper-step.active {
      border-color: rgba(6, 182, 212, 0.4);
      background: linear-gradient(135deg, rgba(6, 182, 212, 0.08) 0%, rgba(15, 23, 42, 0.5) 100%);
    }

    .step-num {
      width: 1.8rem;
      height: 1.8rem;
      display: grid;
      place-items: center;
      border-radius: 6px;
      background: rgba(6, 182, 212, 0.15);
      color: var(--cyan);
      font-size: 0.75rem;
      font-weight: 800;
      font-family: var(--font-mono);
      flex-shrink: 0;
    }

    .step-info {
      display: flex;
      flex-direction: column;
      min-width: 0;
    }

    .step-name {
      font-size: 0.8rem;
      color: var(--text-primary);
      font-weight: 700;
    }

    .step-desc {
      font-size: 0.68rem;
      color: var(--text-secondary);
    }

    .forensic-stage-card {
      margin-bottom: 1.25rem;
      padding: 1.25rem;
    }

    .stage-card-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 1rem;
      border-bottom: 1px solid var(--border-subtle);
      padding-bottom: 0.65rem;
    }

    .stage-tag {
      font-size: 0.65rem;
      font-weight: 800;
      font-family: var(--font-mono);
      letter-spacing: 0.08em;
      color: var(--cyan);
      background: rgba(6, 182, 212, 0.12);
      padding: 2px 6px;
      border-radius: 4px;
      margin-right: 8px;
    }

    .stage-title {
      margin: 0;
      font-size: 0.95rem;
      font-weight: 700;
      color: var(--text-primary);
      flex: 1 1 auto;
    }

    .stage-subtitle {
      margin: 0 0 0.65rem 0;
      font-size: 0.84rem;
      font-weight: 700;
      color: var(--text-primary);
    }

    .deobf-stepper-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 0.75rem;
    }

    .deobf-step-card {
      padding: 0.85rem;
      border-radius: var(--radius-md);
      background: rgba(0, 0, 0, 0.2);
      border: 1px solid var(--border-subtle);
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .deobf-step-lbl {
      font-size: 0.68rem;
      font-weight: 750;
      letter-spacing: 0.05em;
      color: var(--cyan);
      font-family: var(--font-mono);
    }

    .deobf-code-preview {
      margin: 0;
      padding: 0.5rem 0.65rem;
      border-radius: 4px;
      background: var(--surface-input);
      border: 1px solid rgba(255, 255, 255, 0.04);
      color: var(--text-primary);
      font-family: var(--font-mono);
      font-size: 0.75rem;
      max-height: 85px;
      overflow-y: auto;
      white-space: pre-wrap;
      word-break: break-all;
    }

    .layer-matrix-grid {
      display: flex;
      flex-direction: column;
      gap: 0.65rem;
    }

    .layer-matrix-row {
      display: flex;
      align-items: center;
      gap: 1rem;
      padding: 0.65rem 0.85rem;
      border-radius: var(--radius-md);
      background: rgba(0, 0, 0, 0.2);
      border: 1px solid var(--border-subtle);
    }

    .layer-name-cell {
      flex: 0 0 200px;
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-primary);
    }

    .layer-bar-track {
      flex: 1 1 auto;
      height: 8px;
      border-radius: 4px;
      background: rgba(255, 255, 255, 0.05);
      overflow: hidden;
      position: relative;
    }

    .layer-bar-fill {
      height: 100%;
      border-radius: 4px;
      transition: width 0.4s ease;
    }

    .layer-verdict-cell {
      flex: 0 0 110px;
      text-align: right;
    }

    .family-dist-bars {
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
    }

    .fam-bar-item {
      display: flex;
      flex-direction: column;
      gap: 3px;
    }

    .fam-bar-meta {
      display: flex;
      justify-content: space-between;
      font-size: 0.74rem;
      color: var(--text-secondary);
    }

    .fam-bar-track {
      width: 100%;
      height: 6px;
      border-radius: 3px;
      background: rgba(255, 255, 255, 0.05);
      overflow: hidden;
    }

    .fam-bar-fill {
      height: 100%;
      border-radius: 3px;
      background: linear-gradient(90deg, #06b6d4, #10b981);
    }

    .evidence-code-block {
      padding: 1rem;
      border-radius: var(--radius-md);
      background: var(--surface-input);
      border: 1px solid var(--border-card);
      font-family: var(--font-mono);
      font-size: 0.82rem;
      line-height: 1.6;
      color: var(--text-primary);
      white-space: pre-wrap;
      word-break: break-all;
      max-height: 220px;
      overflow-y: auto;
    }

    .evidence-span-highlight {
      background: rgba(239, 68, 68, 0.25);
      border-bottom: 2px solid #ef4444;
      color: #fca5a5;
      padding: 1px 3px;
      border-radius: 2px;
      font-weight: 600;
    }

    /* Miniature Sparklines */
    .sparkline-svg {
      width: 60px;
      height: 20px;
      display: inline-block;
      vertical-align: middle;
      margin-left: 6px;
    }

    /* Modern Styled Checkboxes */
    input[type="checkbox"] {
      appearance: none;
      -webkit-appearance: none;
      width: 15px;
      height: 15px;
      border: 1.5px solid var(--border-input);
      border-radius: 4px;
      background: var(--surface-input);
      cursor: pointer;
      position: relative;
      display: inline-block;
      vertical-align: middle;
      transition: all 0.15s ease;
    }

    input[type="checkbox"]:checked {
      background: #06B6D4;
      border-color: #06B6D4;
    }

    input[type="checkbox"]:checked::after {
      content: "";
      position: absolute;
      left: 4px;
      top: 1px;
      width: 4px;
      height: 8px;
      border: solid #080C14;
      border-width: 0 2px 2px 0;
      transform: rotate(45deg);
    }

    /* Modern Button Hover & Press */
    .primary-btn, .btn, .theme-toggle-btn {
      transition: transform 0.15s ease, box-shadow 0.15s ease, background 0.15s ease !important;
    }
    .primary-btn:hover, .btn:hover, .theme-toggle-btn:hover {
      transform: translateY(-1px);
    }
    .primary-btn:active, .btn:active, .theme-toggle-btn:active {
      transform: translateY(0);
    }
'''
    # Append telemetry CSS right before </style>
    style_end = content.find("</style>")
    if style_end != -1:
        content = content[:style_end] + telemetry_css + "\n  " + content[style_end:]
        print("5. Appended Telemetry & Forensic CSS before </style>.")

    INDEX_HTML_PATH.write_text(content, encoding="utf-8")
    print("Stage 1 of overhaul complete.")

if __name__ == "__main__":
    apply_overhaul()

