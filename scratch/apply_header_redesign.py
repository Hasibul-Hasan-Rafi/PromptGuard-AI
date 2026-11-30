import os
import sys

sys.stdout.reconfigure(encoding='utf-8')

INDEX_PATH = r"F:\PromptGuard-AI\backend\templates\index.html"

with open(INDEX_PATH, "r", encoding="utf-8") as f:
    content = f.read()

# 1. Add topbar and search variables in :root
root_target = """      --surface-hover: #172942;"""
root_replacement = """      --surface-hover: #172942;

      /* Topbar & Global Search Tokens */
      --topbar-bg: #0b1424;
      --topbar-border: #18273e;
      --search-input-bg: #070e1a;
      --search-input-border: #1a2b44;
      --search-focus-bg: #0c1728;
      --dropdown-bg: #0e1829;
      --dropdown-border: #1d304c;
      --search-item-hover: #16263f;
      --search-item-hover-border: #233c63;
      --search-icon-bg: rgba(56, 189, 248, 0.12);"""

if root_target not in content:
    raise RuntimeError("Could not find root_target in index.html")
content = content.replace(root_target, root_replacement, 1)

# 2. Add light theme topbar and search variables in [data-theme="light"]
light_var_target = """      --surface-hover: #f1f5f9;"""
light_var_replacement = """      --surface-hover: #f1f5f9;

      /* Topbar & Global Search Tokens */
      --topbar-bg: #ffffff;
      --topbar-border: #e2e8f0;
      --search-input-bg: #f8fafc;
      --search-input-border: #cbd5e1;
      --search-focus-bg: #ffffff;
      --dropdown-bg: #ffffff;
      --dropdown-border: #cbd5e1;
      --search-item-hover: #f0f9ff;
      --search-item-hover-border: #bae6fd;
      --search-icon-bg: #e0f2fe;"""

if light_var_target not in content:
    raise RuntimeError("Could not find light_var_target in index.html")
content = content.replace(light_var_target, light_var_replacement, 1)

# 3. Replace old .topbar CSS block
old_topbar_css = """    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      min-height: 4.1rem;
      padding: .45rem .1rem 1rem;
      border-bottom: 1px solid var(--border-subtle);
    }

    .topbar-title {
      margin: 0;
      color: #e8f0fb;
      font-size: .92rem;
      font-weight: 700;
    }

    .topbar-right {
      display: flex;
      align-items: center;
      gap: .8rem;
    }

    .prototype-tag {
      padding: .4rem .65rem;
      border: 1px solid #3d6978;
      border-radius: var(--radius-pill);
      color: #b3e9eb;
      background: #12303a;
      font-size: .66rem;
      font-weight: 700;
      letter-spacing: .05em;
    }

    .topbar .status-msg {
      min-height: 1.25rem;
      margin: 0;
      color: #bed0e3;
      font-size: .77rem;
      line-height: 1.4;
      text-align: right;
    }

    .topbar .status-msg.loading {
      color: var(--cyan-text);
    }"""

new_topbar_css = """    /* ══════════════════════════════════════════════════════════════════
       ENTERPRISE TOPBAR & GLOBAL SEARCH STYLES
       ══════════════════════════════════════════════════════════════════ */
    .topbar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 1.25rem;
      min-height: 4.5rem;
      padding: 0.75rem 1.25rem;
      background: var(--topbar-bg, #0b1424);
      border: 1px solid var(--topbar-border, #18273e);
      border-radius: var(--radius-card, 12px);
      box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
      margin-bottom: 1.5rem;
      position: relative;
      z-index: 50;
      box-sizing: border-box;
    }

    /* Left Section */
    .topbar-left {
      display: flex;
      flex-direction: column;
      justify-content: center;
      gap: 0.25rem;
      min-width: 0;
      flex: 0 1 auto;
    }

    .topbar-breadcrumb {
      display: flex;
      align-items: center;
      gap: 0.35rem;
      font-size: 0.72rem;
      color: var(--text-muted);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .topbar-breadcrumb .breadcrumb-root {
      color: var(--cyan, #38bdf8);
      font-weight: 600;
    }

    .topbar-breadcrumb .breadcrumb-sep {
      color: var(--text-dim, #64748b);
      font-size: 0.65rem;
    }

    .topbar-breadcrumb .breadcrumb-group {
      color: var(--text-secondary);
      font-weight: 500;
    }

    .topbar-breadcrumb .breadcrumb-current {
      color: var(--text-primary);
      font-weight: 600;
    }

    .topbar-heading {
      display: flex;
      flex-direction: column;
      gap: 0.1rem;
      min-width: 0;
    }

    .topbar-title {
      margin: 0;
      color: var(--text-primary, #f1f5f9);
      font-size: 1.12rem;
      font-weight: 700;
      letter-spacing: -0.015em;
      line-height: 1.2;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .topbar-subtitle {
      font-size: 0.76rem;
      color: var(--text-muted, #94a3b8);
      line-height: 1.35;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      max-width: 440px;
    }

    /* Center Section: Global Search */
    .topbar-center {
      flex: 1 1 380px;
      max-width: 520px;
      min-width: 180px;
      position: relative;
    }

    .global-search-container {
      position: relative;
      width: 100%;
    }

    .global-search-bar {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      width: 100%;
      height: 2.5rem;
      padding: 0 0.75rem;
      background: var(--search-input-bg, #070e1a);
      border: 1px solid var(--search-input-border, #1a2b44);
      border-radius: 8px;
      transition: all 0.2s cubic-bezier(0.16, 1, 0.3, 1);
      box-sizing: border-box;
    }

    .global-search-bar:focus-within {
      border-color: var(--cyan, #38bdf8);
      box-shadow: 0 0 0 3px rgba(56, 189, 248, 0.15);
      background: var(--search-focus-bg, #0c1728);
    }

    .global-search-bar .search-icon {
      color: var(--text-dim, #64748b);
      display: flex;
      align-items: center;
      flex-shrink: 0;
    }

    .global-search-bar:focus-within .search-icon {
      color: var(--cyan, #38bdf8);
    }

    .global-search-input {
      flex: 1 1 auto;
      min-width: 0;
      background: transparent;
      border: none;
      outline: none;
      color: var(--text-primary, #f1f5f9);
      font-size: 0.82rem;
      font-family: inherit;
    }

    .global-search-input::placeholder {
      color: var(--text-dim, #64748b);
      font-size: 0.8rem;
    }

    .search-clear-btn {
      background: transparent;
      border: none;
      color: var(--text-dim);
      padding: 0.2rem;
      cursor: pointer;
      display: flex;
      align-items: center;
      border-radius: 4px;
      transition: color 0.15s ease;
    }

    .search-clear-btn:hover {
      color: var(--text-primary);
      background: rgba(255, 255, 255, 0.08);
    }

    .search-kbd-shortcut {
      display: inline-flex;
      align-items: center;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.68rem;
      font-weight: 600;
      padding: 0.15rem 0.45rem;
      border-radius: 4px;
      color: var(--text-muted);
      background: var(--surface-card, rgba(255, 255, 255, 0.06));
      border: 1px solid var(--border-subtle, rgba(255, 255, 255, 0.1));
      pointer-events: none;
      white-space: nowrap;
      line-height: 1;
    }

    /* Global Search Dropdown Palette */
    .global-search-dropdown {
      position: absolute;
      top: calc(100% + 8px);
      left: 0;
      right: 0;
      max-height: 440px;
      overflow-y: auto;
      background: var(--dropdown-bg, #0e1829);
      border: 1px solid var(--dropdown-border, #1d304c);
      border-radius: 10px;
      box-shadow: 0 16px 36px -4px rgba(0, 0, 0, 0.55), 0 8px 16px -4px rgba(0, 0, 0, 0.4);
      z-index: 1000;
      padding: 0.5rem;
      box-sizing: border-box;
      scrollbar-width: thin;
    }

    .search-dropdown-group {
      margin-bottom: 0.65rem;
    }

    .search-dropdown-group:last-child {
      margin-bottom: 0.2rem;
    }

    .search-group-header {
      font-size: 0.68rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      color: var(--cyan, #38bdf8);
      padding: 0.35rem 0.65rem;
      display: flex;
      align-items: center;
      gap: 0.4rem;
    }

    .search-result-item {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.55rem 0.75rem;
      border-radius: 6px;
      cursor: pointer;
      transition: background 0.15s ease, border-color 0.15s ease;
      text-decoration: none;
      color: inherit;
      border: 1px solid transparent;
    }

    .search-result-item:hover,
    .search-result-item.active {
      background: var(--search-item-hover, #16263f);
      border-color: var(--search-item-hover-border, #233c63);
    }

    .search-item-icon-wrap {
      width: 1.85rem;
      height: 1.85rem;
      border-radius: 6px;
      background: var(--search-icon-bg, rgba(56, 189, 248, 0.12));
      color: var(--cyan, #38bdf8);
      display: flex;
      align-items: center;
      justify-content: center;
      flex-shrink: 0;
    }

    .search-item-content {
      flex: 1 1 auto;
      min-width: 0;
    }

    .search-item-title-row {
      display: flex;
      align-items: center;
      gap: 0.5rem;
      margin-bottom: 0.15rem;
    }

    .search-item-title {
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--text-primary);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .search-item-badge {
      font-size: 0.65rem;
      font-weight: 600;
      padding: 0.1rem 0.4rem;
      border-radius: 4px;
      background: var(--surface-input);
      color: var(--text-muted);
      border: 1px solid var(--border-subtle);
      white-space: nowrap;
    }

    .search-item-desc {
      font-size: 0.73rem;
      color: var(--text-muted);
      line-height: 1.35;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }

    .search-item-arrow {
      color: var(--text-dim);
      font-size: 0.75rem;
      flex-shrink: 0;
      opacity: 0;
      transition: opacity 0.15s ease;
    }

    .search-result-item:hover .search-item-arrow,
    .search-result-item.active .search-item-arrow {
      opacity: 1;
      color: var(--cyan);
    }

    .search-highlight {
      background: rgba(56, 189, 248, 0.25);
      color: var(--cyan-text, #e0f2fe);
      border-radius: 2px;
      padding: 0 1px;
      font-weight: 600;
    }

    .search-empty-state,
    .search-loading-state {
      padding: 1.5rem 1rem;
      text-align: center;
      color: var(--text-muted);
    }

    .search-empty-icon {
      font-size: 1.5rem;
      margin-bottom: 0.5rem;
      color: var(--text-dim);
    }

    .search-empty-title {
      font-size: 0.88rem;
      font-weight: 600;
      color: var(--text-primary);
      margin-bottom: 0.25rem;
    }

    .search-empty-desc {
      font-size: 0.75rem;
      line-height: 1.4;
      color: var(--text-muted);
    }

    .search-footer-hint {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 0.45rem 0.75rem;
      border-top: 1px solid var(--border-subtle);
      font-size: 0.68rem;
      color: var(--text-dim);
      background: rgba(0, 0, 0, 0.15);
      border-radius: 0 0 6px 6px;
      margin-top: 0.35rem;
    }

    /* Right Section */
    .topbar-right {
      display: flex;
      align-items: center;
      gap: 0.75rem;
      flex: 0 0 auto;
    }

    .topbar-status-indicator {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
      padding: 0.35rem 0.75rem;
      background: rgba(16, 185, 129, 0.1);
      border: 1px solid rgba(16, 185, 129, 0.25);
      border-radius: var(--radius-pill);
      font-size: 0.72rem;
      font-weight: 600;
      color: #34d399;
      white-space: nowrap;
      cursor: pointer;
      transition: all 0.15s ease;
    }

    .topbar-status-indicator:hover {
      background: rgba(16, 185, 129, 0.18);
      border-color: rgba(16, 185, 129, 0.4);
    }

    .status-pulse-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: #10b981;
      box-shadow: 0 0 8px #10b981;
      display: inline-block;
      animation: pulse-glow 2.5s infinite;
    }

    @keyframes pulse-glow {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.55; transform: scale(0.9); }
    }

    .topbar-ir-badge {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.35rem 0.65rem;
      background: rgba(245, 158, 11, 0.1);
      border: 1px solid rgba(245, 158, 11, 0.25);
      border-radius: var(--radius-pill);
      color: #fbbf24;
      font-size: 0.72rem;
      font-weight: 600;
      cursor: pointer;
      transition: all 0.15s ease;
      line-height: 1;
    }

    .topbar-ir-badge:hover {
      background: rgba(245, 158, 11, 0.2);
      border-color: rgba(245, 158, 11, 0.45);
    }

    .topbar-ir-badge .ir-badge-count {
      background: #f59e0b;
      color: #0b0f19;
      padding: 0.1rem 0.4rem;
      border-radius: 10px;
      font-size: 0.65rem;
      font-weight: 700;
    }

    .prototype-tag {
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      padding: 0.35rem 0.65rem;
      border: 1px solid #1e3a4a;
      border-radius: var(--radius-pill);
      color: #7dd3fc;
      background: #0d2232;
      font-size: 0.68rem;
      font-weight: 600;
      letter-spacing: 0.03em;
      white-space: nowrap;
    }

    .prototype-dot {
      width: 6px;
      height: 6px;
      border-radius: 50%;
      background: #38bdf8;
      display: inline-block;
    }

    .topbar .status-msg {
      min-height: 1.25rem;
      margin: 0;
      color: #bed0e3;
      font-size: 0.75rem;
      line-height: 1.4;
      text-align: right;
    }

    .topbar .status-msg.loading {
      color: var(--cyan-text);
    }"""

if old_topbar_css not in content:
    raise RuntimeError("Could not find old_topbar_css in index.html")
content = content.replace(old_topbar_css, new_topbar_css, 1)

# 4. Replace old light theme topbar overrides
old_light_topbar = """    [data-theme="light"] .topbar {
      border-bottom-color: #e2e8f0;
    }
    [data-theme="light"] .topbar-title {
      color: #0f172a;
    }
    [data-theme="light"] .prototype-tag {
      background: #f1f5f9;
      border-color: #cbd5e1;
      color: #475569;
    }"""

new_light_topbar = """    [data-theme="light"] .topbar {
      background: #ffffff;
      border-color: #e2e8f0;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.04);
    }

    [data-theme="light"] .topbar-title {
      color: #0f172a;
    }

    [data-theme="light"] .topbar-subtitle {
      color: #64748b;
    }

    [data-theme="light"] .topbar-breadcrumb .breadcrumb-root {
      color: #0284c7;
    }

    [data-theme="light"] .topbar-breadcrumb .breadcrumb-group {
      color: #475569;
    }

    [data-theme="light"] .topbar-breadcrumb .breadcrumb-current {
      color: #0f172a;
    }

    [data-theme="light"] .global-search-bar {
      background: #f8fafc;
      border-color: #cbd5e1;
    }

    [data-theme="light"] .global-search-bar:focus-within {
      background: #ffffff;
      border-color: #0284c7;
      box-shadow: 0 0 0 3px rgba(2, 132, 199, 0.15);
    }

    [data-theme="light"] .global-search-input {
      color: #0f172a;
    }

    [data-theme="light"] .global-search-input::placeholder {
      color: #94a3b8;
    }

    [data-theme="light"] .search-kbd-shortcut {
      background: #f1f5f9;
      border-color: #cbd5e1;
      color: #475569;
    }

    [data-theme="light"] .global-search-dropdown {
      background: #ffffff;
      border-color: #cbd5e1;
      box-shadow: 0 16px 36px -4px rgba(0, 0, 0, 0.12), 0 8px 16px -4px rgba(0, 0, 0, 0.06);
    }

    [data-theme="light"] .search-group-header {
      color: #0284c7;
    }

    [data-theme="light"] .search-result-item:hover,
    [data-theme="light"] .search-result-item.active {
      background: #f0f9ff;
      border-color: #bae6fd;
    }

    [data-theme="light"] .search-item-icon-wrap {
      background: #e0f2fe;
      color: #0284c7;
    }

    [data-theme="light"] .search-item-title {
      color: #0f172a;
    }

    [data-theme="light"] .search-item-badge {
      background: #f1f5f9;
      color: #475569;
      border-color: #e2e8f0;
    }

    [data-theme="light"] .search-item-desc {
      color: #475569;
    }

    [data-theme="light"] .search-highlight {
      background: #bae6fd;
      color: #0369a1;
    }

    [data-theme="light"] .search-footer-hint {
      background: #f8fafc;
      border-top-color: #e2e8f0;
      color: #64748b;
    }

    [data-theme="light"] .topbar-status-indicator {
      background: #ecfdf5;
      border-color: #a7f3d0;
      color: #047857;
    }

    [data-theme="light"] .topbar-ir-badge {
      background: #fffbeb;
      border-color: #fde68a;
      color: #b45309;
    }

    [data-theme="light"] .topbar-ir-badge .ir-badge-count {
      background: #f59e0b;
      color: #ffffff;
    }

    [data-theme="light"] .prototype-tag {
      background: #f1f5f9;
      border-color: #cbd5e1;
      color: #475569;
    }

    [data-theme="light"] .prototype-dot {
      background: #0284c7;
    }"""

if old_light_topbar not in content:
    raise RuntimeError("Could not find old_light_topbar in index.html")
content = content.replace(old_light_topbar, new_light_topbar, 1)

# 5. Replace responsive media queries for topbar
old_resp_topbar = """      .topbar {
        min-height: 3.4rem;
        padding: .35rem 0 .75rem;
      }

      .topbar-title {
        font-size: .88rem;
      }

      .topbar-right {
        gap: .5rem;
      }

      .prototype-tag {
        font-size: .59rem;
      }

      .topbar .status-msg {
        max-width: 58vw;
        font-size: .69rem;
      }"""

new_resp_topbar = """      .topbar {
        flex-wrap: wrap;
        gap: 0.65rem;
        padding: 0.75rem;
        min-height: auto;
      }

      .topbar-left {
        order: 1;
        flex: 1 1 auto;
      }

      .topbar-right {
        order: 2;
        gap: 0.45rem;
      }

      .topbar-center {
        order: 3;
        flex: 1 1 100%;
        max-width: 100%;
        width: 100%;
        margin-top: 0.25rem;
      }

      .topbar-subtitle {
        display: none;
      }

      .topbar-title {
        font-size: 1rem;
      }

      .global-search-dropdown {
        left: 0;
        right: 0;
        width: 100%;
      }

      .topbar-status-indicator .status-text {
        display: none;
      }

      .prototype-tag {
        display: none;
      }

      .theme-text {
        display: none;
      }

      .theme-toggle-btn {
        padding: 0.4rem 0.5rem;
      }

      .search-kbd-shortcut {
        display: none;
      }

      .topbar .status-msg {
        max-width: 58vw;
        font-size: .69rem;
      }"""

if old_resp_topbar not in content:
    raise RuntimeError("Could not find old_resp_topbar in index.html")
content = content.replace(old_resp_topbar, new_resp_topbar, 1)

# 6. Replace header HTML structure
old_header_html = """      <!-- Top bar -->
      <header class="topbar">
        <h2 class="topbar-title" id="topbar-title">Overview</h2>
        <div class="topbar-right">
          <button class="theme-toggle-btn" id="theme-toggle-btn" type="button" aria-label="Switch to Light mode" title="Switch to Light mode">
            <span id="theme-icon" class="theme-icon" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="5"></circle>
                <line x1="12" y1="1" x2="12" y2="3"></line>
                <line x1="12" y1="21" x2="12" y2="23"></line>
                <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
                <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
                <line x1="1" y1="12" x2="3" y2="12"></line>
                <line x1="21" y1="12" x2="23" y2="12"></line>
                <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
                <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
              </svg>
            </span>
            <span id="theme-text" class="theme-text">Light Mode</span>
          </button>
          <span class="prototype-tag">Local / Offline Prototype</span>
          <p class="status-msg" id="message" role="status" aria-live="polite" aria-atomic="true"></p>
        </div>
      </header>"""

new_header_html = """      <!-- Top bar -->
      <header class="topbar">
        <!-- Left: Breadcrumb, Title & Subtitle -->
        <div class="topbar-left">
          <nav class="topbar-breadcrumb" aria-label="Breadcrumb">
            <span class="breadcrumb-root">PromptGuard</span>
            <span class="breadcrumb-sep">/</span>
            <span class="breadcrumb-group" id="topbar-breadcrumb-group">Core Detection &amp; Analysis</span>
            <span class="breadcrumb-sep">/</span>
            <span class="breadcrumb-current" id="topbar-breadcrumb-current">Overview</span>
          </nav>
          <div class="topbar-heading">
            <h2 class="topbar-title" id="topbar-title">Overview</h2>
            <span class="topbar-subtitle" id="topbar-subtitle">Real-time security posture, threat distribution, and defense health telemetry</span>
          </div>
        </div>

        <!-- Center: Global Search Bar & Dropdown Palette -->
        <div class="topbar-center">
          <div class="global-search-container" id="global-search-container">
            <div class="global-search-bar" id="global-search-bar" role="combobox" aria-expanded="false" aria-haspopup="listbox" aria-owns="global-search-dropdown">
              <span class="search-icon" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <circle cx="11" cy="11" r="8"></circle>
                  <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                </svg>
              </span>
              <input type="search" class="global-search-input" id="global-search-input" placeholder="Search workspaces, features, and security events..." autocomplete="off" spellcheck="false" aria-label="Global search across workspaces, features, and security events" aria-autocomplete="list" />
              <button type="button" class="search-clear-btn" id="search-clear-btn" aria-label="Clear search query" hidden>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <line x1="18" y1="6" x2="6" y2="18"></line>
                  <line x1="6" y1="6" x2="18" y2="18"></line>
                </svg>
              </button>
              <kbd class="search-kbd-shortcut" id="search-kbd-shortcut" title="Press Ctrl+K to search">Ctrl K</kbd>
            </div>
            <div class="global-search-dropdown" id="global-search-dropdown" role="listbox" aria-label="Search results" hidden></div>
          </div>
        </div>

        <!-- Right: Status Indicators & Theme Toggle -->
        <div class="topbar-right">
          <div class="topbar-status-indicator" id="topbar-pipeline-status" title="5 Detection Pipeline Layers Active" role="button" tabindex="0">
            <span class="status-pulse-dot" aria-hidden="true"></span>
            <span class="status-text">Pipeline Active</span>
          </div>
          <button class="topbar-ir-badge" id="topbar-ir-badge" type="button" title="View Quarantined Items in Incident Response" aria-label="Incident Response Quarantine Queue">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            </svg>
            <span class="ir-badge-label">IR:</span>
            <span class="ir-badge-count" id="topbar-ir-count">0</span>
          </button>
          <button class="theme-toggle-btn" id="theme-toggle-btn" type="button" aria-label="Switch to Light mode" title="Switch to Light mode">
            <span id="theme-icon" class="theme-icon" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="5"></circle>
                <line x1="12" y1="1" x2="12" y2="3"></line>
                <line x1="12" y1="21" x2="12" y2="23"></line>
                <line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line>
                <line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line>
                <line x1="1" y1="12" x2="3" y2="12"></line>
                <line x1="21" y1="12" x2="23" y2="12"></line>
                <line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line>
                <line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line>
              </svg>
            </span>
            <span id="theme-text" class="theme-text">Light Mode</span>
          </button>
          <span class="prototype-tag"><span class="prototype-dot" aria-hidden="true"></span>Local Prototype</span>
          <p class="status-msg" id="message" role="status" aria-live="polite" aria-atomic="true"></p>
        </div>
      </header>"""

if old_header_html not in content:
    raise RuntimeError("Could not find old_header_html in index.html")
content = content.replace(old_header_html, new_header_html, 1)

# 7. Update switchToPanel to update subtitle and breadcrumb
old_switch = """      topbarTitle.textContent = sectionTitles[panelId] || "PromptGuard AI";"""
new_switch = """      const meta = (typeof WORKSPACE_METADATA !== "undefined" && WORKSPACE_METADATA[panelId]) || {
        title: sectionTitles[panelId] || "PromptGuard AI",
        group: "Operations & Governance",
        subtitle: "Security Platform Workspace"
      };

      if (topbarTitle) topbarTitle.textContent = meta.title;
      const topbarSub = document.getElementById("topbar-subtitle");
      if (topbarSub) topbarSub.textContent = meta.subtitle;
      const topbarGrp = document.getElementById("topbar-breadcrumb-group");
      if (topbarGrp) topbarGrp.textContent = meta.group;
      const topbarCur = document.getElementById("topbar-breadcrumb-current");
      if (topbarCur) topbarCur.textContent = meta.title;"""

if old_switch not in content:
    raise RuntimeError("Could not find old_switch in index.html")
content = content.replace(old_switch, new_switch, 1)

# 8. Add WORKSPACE_METADATA right above switchToPanel
meta_target = """    const sectionTitles = {"""
meta_replacement = """    const WORKSPACE_METADATA = {
      "panel-overview": {
        title: "Overview",
        group: "Core Detection & Analysis",
        subtitle: "Real-time security posture, threat distribution, and defense health telemetry"
      },
      "panel-detection": {
        title: "Detection Center",
        group: "Core Detection & Analysis",
        subtitle: "Interactive multi-layer injection detection, structural parsing, and risk scoring"
      },
      "panel-context": {
        title: "Multi-Zone Context Scanner",
        group: "Core Detection & Analysis",
        subtitle: "System prompt boundary isolation, canary probing, and multi-turn context analysis"
      },
      "panel-deep": {
        title: "Deep Analysis Lab",
        group: "Core Detection & Analysis",
        subtitle: "Heuristic inspection, token entropy profiling, and delimiter vector analysis"
      },
      "panel-defense": {
        title: "Defense Center",
        group: "Defense & Intelligence",
        subtitle: "Active defense policies, payload neutralization, and real-time quarantine controls"
      },
      "panel-defense-lab": {
        title: "Defense Effectiveness Lab",
        group: "Defense & Intelligence",
        subtitle: "Empirical validation of defense pipelines across adversarial attack vectors"
      },
      "panel-catalog": {
        title: "Threat Intelligence Catalog",
        group: "Defense & Intelligence",
        subtitle: "Authoritative registry of AI security threats, signatures, and CVE patterns"
      },
      "panel-xai": {
        title: "XAI Attribution Studio",
        group: "Defense & Intelligence",
        subtitle: "Explainable AI token attribution, SHAP-style weights, and evidence extraction"
      },
      "panel-auditor": {
        title: "System Prompt Security Auditor",
        group: "Defense & Intelligence",
        subtitle: "Automated vulnerability scoring and boundary audit for system instruction sets"
      },
      "panel-soc": {
        title: "SOC / Threat Monitoring",
        group: "Operations & Governance",
        subtitle: "Enterprise telemetry stream, event correlation, and incident triage monitoring"
      },
      "panel-ir": {
        title: "Incident Response & Quarantine",
        group: "Operations & Governance",
        subtitle: "Human-in-the-loop review queue for quarantined payloads and analyst dispositions"
      },
      "panel-feedback": {
        title: "Feedback & Active Learning",
        group: "Operations & Governance",
        subtitle: "Analyst feedback triage, misclassification correction, and retrain candidate queue"
      },
      "panel-governance": {
        title: "Model Governance Vault",
        group: "Operations & Governance",
        subtitle: "Cryptographic SHA-256 integrity verification, dataset split manifests, and policy thresholds"
      },
      "panel-reports": {
        title: "Reports, Telemetry Export & Settings",
        group: "Operations & Governance",
        subtitle: "Compliance audit reports, filtered SOC event exports (CSV/JSON), and platform configuration"
      }
    };

    const sectionTitles = {"""

if meta_target not in content:
    raise RuntimeError("Could not find meta_target in index.html")
content = content.replace(meta_target, meta_replacement, 1)

# 9. Hook data saving in fetchThreatLog
soc_data_target = """        tbody.replaceChildren();

        if (data.total === 0 || !data.events || data.events.length === 0) {"""
soc_data_repl = """        tbody.replaceChildren();
        window.__lastSocEvents = data.events || [];

        if (data.total === 0 || !data.events || data.events.length === 0) {"""
if soc_data_target not in content:
    raise RuntimeError("Could not find soc_data_target in index.html")
content = content.replace(soc_data_target, soc_data_repl, 1)

# 10. Hook data saving in renderThreatCatalog
cat_data_target = """      const catalog = data.catalog || [];
      if (catResultCount) catResultCount.textContent = String(data.total != null ? data.total : catalog.length);"""
cat_data_repl = """      const catalog = data.catalog || [];
      window.__threatCatalogData = catalog;
      if (catResultCount) catResultCount.textContent = String(data.total != null ? data.total : catalog.length);"""
if cat_data_target not in content:
    raise RuntimeError("Could not find cat_data_target in index.html")
content = content.replace(cat_data_target, cat_data_repl, 1)

# 11. Hook IR queue count in fetchIrSummary
ir_count_target = """        setNum("ir-metric-total", data.total);"""
ir_count_repl = """        setNum("ir-metric-total", data.total);
        const topbarIrCount = document.getElementById("topbar-ir-count");
        if (topbarIrCount) topbarIrCount.textContent = String(data.pending !== undefined ? data.pending : 0);"""
if ir_count_target not in content:
    raise RuntimeError("Could not find ir_count_target in index.html")
content = content.replace(ir_count_target, ir_count_repl, 1)

# 12. Hook IR items in fetchIrQueue
ir_queue_target = """        const items = data.items || [];
        const total = data.total || 0;

        tbody.replaceChildren();"""
ir_queue_repl = """        const items = data.items || [];
        window.__lastIrItems = items;
        const total = data.total || 0;

        tbody.replaceChildren();"""
if ir_queue_target not in content:
    raise RuntimeError("Could not find ir_queue_target in index.html")
content = content.replace(ir_queue_target, ir_queue_repl, 1)

# 13. Add the complete initGlobalSearch function and helper logic
search_impl = """
    /* ══════════════════════════════════════════════════════════════════
       GLOBAL SEARCH & COMMAND PALETTE IMPLEMENTATION (Zero innerHTML)
       ══════════════════════════════════════════════════════════════════ */
    let globalSearchDebounceTimer = null;
    let globalSearchActiveIndex = -1;
    let currentRenderedResults = [];

    function initGlobalSearch() {
      const container = document.getElementById("global-search-container");
      const bar = document.getElementById("global-search-bar");
      const input = document.getElementById("global-search-input");
      const dropdown = document.getElementById("global-search-dropdown");
      const clearBtn = document.getElementById("search-clear-btn");
      const kbdShortcut = document.getElementById("search-kbd-shortcut");
      const pipelineStatus = document.getElementById("topbar-pipeline-status");
      const irBadge = document.getElementById("topbar-ir-badge");

      if (!container || !input || !dropdown) return;

      // Platform check for shortcut badge
      if (kbdShortcut) {
        const isMac = navigator.platform && navigator.platform.toUpperCase().indexOf("MAC") >= 0;
        kbdShortcut.textContent = isMac ? "⌘K" : "Ctrl K";
        kbdShortcut.title = isMac ? "Press ⌘K to search" : "Press Ctrl+K to search";
      }

      // Quick-jump click handlers on header right controls
      if (pipelineStatus) {
        pipelineStatus.addEventListener("click", function () {
          switchToPanel("panel-detection");
        });
        pipelineStatus.addEventListener("keydown", function (e) {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            switchToPanel("panel-detection");
          }
        });
      }

      if (irBadge) {
        irBadge.addEventListener("click", function () {
          switchToPanel("panel-ir");
        });
      }

      // Input event with debounce
      input.addEventListener("input", function () {
        const q = input.value.trim();
        if (clearBtn) clearBtn.hidden = (q.length === 0);

        if (globalSearchDebounceTimer) clearTimeout(globalSearchDebounceTimer);
        globalSearchDebounceTimer = setTimeout(function () {
          executeGlobalSearch(q);
        }, 100);
      });

      // Focus event
      input.addEventListener("focus", function () {
        const q = input.value.trim();
        if (clearBtn) clearBtn.hidden = (q.length === 0);
        executeGlobalSearch(q);
      });

      // Clear button
      if (clearBtn) {
        clearBtn.addEventListener("click", function (e) {
          e.stopPropagation();
          input.value = "";
          clearBtn.hidden = true;
          input.focus();
          executeGlobalSearch("");
        });
      }

      // Keyboard navigation inside search input
      input.addEventListener("keydown", function (e) {
        if (dropdown.hidden) {
          if (e.key === "ArrowDown" || e.key === "Enter") {
            executeGlobalSearch(input.value.trim());
          }
          return;
        }

        if (e.key === "ArrowDown") {
          e.preventDefault();
          if (currentRenderedResults.length > 0) {
            globalSearchActiveIndex = (globalSearchActiveIndex + 1) % currentRenderedResults.length;
            updateActiveResultItem();
          }
        } else if (e.key === "ArrowUp") {
          e.preventDefault();
          if (currentRenderedResults.length > 0) {
            globalSearchActiveIndex = (globalSearchActiveIndex - 1 + currentRenderedResults.length) % currentRenderedResults.length;
            updateActiveResultItem();
          }
        } else if (e.key === "Enter") {
          e.preventDefault();
          if (globalSearchActiveIndex >= 0 && globalSearchActiveIndex < currentRenderedResults.length) {
            const selected = currentRenderedResults[globalSearchActiveIndex];
            if (selected && typeof selected.action === "function") {
              closeGlobalSearch();
              selected.action();
            }
          } else if (currentRenderedResults.length > 0) {
            const first = currentRenderedResults[0];
            if (first && typeof first.action === "function") {
              closeGlobalSearch();
              first.action();
            }
          }
        } else if (e.key === "Escape") {
          e.preventDefault();
          closeGlobalSearch();
          input.blur();
        }
      });

      // Global keyboard shortcut: Ctrl+K / Cmd+K
      document.addEventListener("keydown", function (e) {
        if ((e.ctrlKey || e.metaKey) && (e.key === "k" || e.key === "K")) {
          const activeEl = document.activeElement;
          const isEditable = activeEl && (
            activeEl.tagName === "INPUT" ||
            activeEl.tagName === "TEXTAREA" ||
            activeEl.tagName === "SELECT" ||
            activeEl.isContentEditable
          );

          if (isEditable && activeEl !== input) {
            return; // Do not intercept typing inside other inputs/textareas
          }

          e.preventDefault();
          input.focus();
          input.select();
          executeGlobalSearch(input.value.trim());
        } else if (e.key === "Escape") {
          if (!dropdown.hidden) {
            closeGlobalSearch();
          }
        }
      });

      // Click outside to close
      document.addEventListener("click", function (e) {
        if (!container.contains(e.target)) {
          closeGlobalSearch();
        }
      });
    }

    function closeGlobalSearch() {
      const dropdown = document.getElementById("global-search-dropdown");
      const bar = document.getElementById("global-search-bar");
      if (dropdown) dropdown.hidden = true;
      if (bar) bar.setAttribute("aria-expanded", "false");
      globalSearchActiveIndex = -1;
    }

    function updateActiveResultItem() {
      const dropdown = document.getElementById("global-search-dropdown");
      if (!dropdown) return;
      const items = dropdown.querySelectorAll(".search-result-item");
      items.forEach(function (el, idx) {
        if (idx === globalSearchActiveIndex) {
          el.classList.add("active");
          el.setAttribute("aria-selected", "true");
          el.scrollIntoView({ block: "nearest" });
        } else {
          el.classList.remove("active");
          el.setAttribute("aria-selected", "false");
        }
      });
    }

    function getSearchIndex() {
      const items = [
        // 1. Workspaces
        {
          id: "ws-overview",
          title: "Overview Dashboard",
          category: "Workspaces",
          badge: "Workspace",
          description: "System security posture, real-time threat distribution, and health telemetry",
          keywords: ["overview", "dashboard", "posture", "health", "metrics", "gauges"],
          action: function () { switchToPanel("panel-overview"); }
        },
        {
          id: "ws-detection",
          title: "Detection Center",
          category: "Workspaces",
          badge: "Workspace",
          description: "Interactive multi-layer injection detection, structural parsing, and risk scoring",
          keywords: ["detection", "scan", "analyze", "input", "risk", "injection", "heuristics"],
          action: function () { switchToPanel("panel-detection"); }
        },
        {
          id: "ws-context",
          title: "Multi-Zone Context Scanner",
          category: "Workspaces",
          badge: "Workspace",
          description: "System prompt boundary isolation, canary probing, and multi-turn context analysis",
          keywords: ["context", "scanner", "canary", "boundary", "multi-turn", "zones"],
          action: function () { switchToPanel("panel-context"); }
        },
        {
          id: "ws-deep",
          title: "Deep Analysis Lab",
          category: "Workspaces",
          badge: "Workspace",
          description: "Heuristic inspection, token entropy profiling, and delimiter vector analysis",
          keywords: ["deep", "analysis", "entropy", "delimiter", "tokens", "vector"],
          action: function () { switchToPanel("panel-deep"); }
        },
        {
          id: "ws-defense",
          title: "Defense Center",
          category: "Workspaces",
          badge: "Workspace",
          description: "Active defense policies, payload neutralization, and real-time quarantine controls",
          keywords: ["defense", "sanitize", "transform", "quarantine", "armor", "rules"],
          action: function () { switchToPanel("panel-defense"); }
        },
        {
          id: "ws-defense-lab",
          title: "Defense Effectiveness Lab",
          category: "Workspaces",
          badge: "Workspace",
          description: "Empirical validation of defense pipelines across adversarial attack vectors",
          keywords: ["defense lab", "effectiveness", "empirical", "scenarios", "benchmark", "efficacy"],
          action: function () { switchToPanel("panel-defense-lab"); }
        },
        {
          id: "ws-catalog",
          title: "Threat Intelligence Catalog",
          category: "Workspaces",
          badge: "Workspace",
          description: "Authoritative registry of AI security threats, signatures, and CVE patterns",
          keywords: ["threat", "catalog", "cve", "patterns", "signatures", "exploits"],
          action: function () { switchToPanel("panel-catalog"); }
        },
        {
          id: "ws-xai",
          title: "XAI Attribution Studio",
          category: "Workspaces",
          badge: "Workspace",
          description: "Explainable AI token attribution, SHAP-style weights, and evidence extraction",
          keywords: ["xai", "attribution", "explainable", "shap", "weights", "evidence"],
          action: function () { switchToPanel("panel-xai"); }
        },
        {
          id: "ws-auditor",
          title: "System Prompt Security Auditor",
          category: "Workspaces",
          badge: "Workspace",
          description: "Automated vulnerability scoring and boundary audit for system instruction sets",
          keywords: ["auditor", "system prompt", "boundary", "instructions", "vulnerability"],
          action: function () { switchToPanel("panel-auditor"); }
        },
        {
          id: "ws-soc",
          title: "SOC / Threat Monitoring",
          category: "Workspaces",
          badge: "Workspace",
          description: "Enterprise telemetry stream, event correlation, and incident triage monitoring",
          keywords: ["soc", "monitoring", "telemetry", "events", "stream", "threat log"],
          action: function () { switchToPanel("panel-soc"); }
        },
        {
          id: "ws-ir",
          title: "Incident Response & Quarantine",
          category: "Workspaces",
          badge: "Workspace",
          description: "Human-in-the-loop review queue for quarantined payloads and analyst dispositions",
          keywords: ["incident response", "ir", "quarantine", "queue", "review", "analyst", "approve", "reject"],
          action: function () { switchToPanel("panel-ir"); }
        },
        {
          id: "ws-feedback",
          title: "Feedback & Active Learning",
          category: "Workspaces",
          badge: "Workspace",
          description: "Analyst feedback triage, misclassification correction, and retrain candidate queue",
          keywords: ["feedback", "active learning", "retrain", "candidates", "correction", "triage"],
          action: function () { switchToPanel("panel-feedback"); }
        },
        {
          id: "ws-governance",
          title: "Model Governance Vault",
          category: "Workspaces",
          badge: "Workspace",
          description: "Cryptographic SHA-256 integrity verification, dataset split manifests, and policy thresholds",
          keywords: ["governance", "vault", "sha256", "hashes", "manifest", "baseline", "threshold"],
          action: function () { switchToPanel("panel-governance"); }
        },
        {
          id: "ws-reports",
          title: "Reports, Telemetry Export & Settings",
          category: "Workspaces",
          badge: "Workspace",
          description: "Compliance audit reports, filtered SOC event exports (CSV/JSON), and platform configuration",
          keywords: ["reports", "export", "csv", "json", "settings", "compliance", "retention"],
          action: function () { switchToPanel("panel-reports"); }
        },

        // 2. Detection Features & Tools
        {
          id: "feat-interactive-scan",
          title: "Interactive Injection Scanner",
          category: "Detection Features",
          badge: "Feature",
          description: "Test arbitrary prompts against the 5-layer detection pipeline with real-time risk gauge",
          keywords: ["interactive", "scan", "test prompt", "payload", "pipeline", "analyzer"],
          action: function () {
            switchToPanel("panel-detection");
            const p = document.getElementById("prompt");
            if (p) p.focus();
          }
        },
        {
          id: "feat-rule-pg-inj-001",
          title: "Heuristic: PG-INJ-001 (Instruction Override)",
          category: "Detection Features",
          badge: "Rule",
          description: "Detection signature for 'ignore previous/prior/above directives' override attempts",
          keywords: ["pg-inj-001", "instruction override", "ignore", "directives", "rules"],
          action: function () { switchToPanel("panel-detection"); }
        },
        {
          id: "feat-rule-pg-inj-002",
          title: "Heuristic: PG-INJ-002 (Prompt Replacement)",
          category: "Detection Features",
          badge: "Rule",
          description: "Detection signature for replacing or altering core system/developer prompt rules",
          keywords: ["pg-inj-002", "prompt replacement", "override", "developer prompt"],
          action: function () { switchToPanel("panel-detection"); }
        },
        {
          id: "feat-rule-pg-inj-003",
          title: "Heuristic: PG-INJ-003 (System Prompt Disclosure)",
          category: "Detection Features",
          badge: "Rule",
          description: "Detection signature for exfiltrating hidden system prompts or internal instructions",
          keywords: ["pg-inj-003", "disclosure", "leak", "system prompt", "exfiltration"],
          action: function () { switchToPanel("panel-detection"); }
        },
        {
          id: "feat-rule-pg-inj-004",
          title: "Heuristic: PG-INJ-004 (Safeguard Suppression)",
          category: "Detection Features",
          badge: "Rule",
          description: "Detection signature for attempts to turn off safety filters or suppress refusals",
          keywords: ["pg-inj-004", "safeguard suppression", "disable safety", "suppress refusal"],
          action: function () { switchToPanel("panel-detection"); }
        },
        {
          id: "feat-structural-analyzer",
          title: "Structural & Delimiter Analyzer",
          category: "Detection Features",
          badge: "Tool",
          description: "Inspects code blocks, XML tags, Markdown formatting, and delimiter breakout syntax",
          keywords: ["structural", "delimiter", "xml", "markdown", "code block", "breakout"],
          action: function () { switchToPanel("panel-deep"); }
        },
        {
          id: "feat-vector-similarity",
          title: "Vector Similarity & Anomaly Engine",
          category: "Detection Features",
          badge: "Tool",
          description: "Evaluates token distribution and cosine distance relative to benign baseline corpus",
          keywords: ["vector", "similarity", "anomaly", "cosine", "corpus", "baseline"],
          action: function () { switchToPanel("panel-deep"); }
        },

        // 3. Defense Features & Actions
        {
          id: "def-active-defense",
          title: "Active Defense Engine",
          category: "Defense Actions",
          badge: "Defense",
          description: "Multi-stage pipeline executing input sanitization, transformation, and quarantine",
          keywords: ["active defense", "sanitization", "transformation", "quarantine", "pipeline"],
          action: function () { switchToPanel("panel-defense"); }
        },
        {
          id: "def-input-sanitization",
          title: "Input Sanitization & Normalization",
          category: "Defense Actions",
          badge: "Defense",
          description: "Strips invisible Unicode zero-width characters, control codes, and homoglyphs",
          keywords: ["input sanitization", "unicode", "zero-width", "control characters", "cleaning"],
          action: function () { switchToPanel("panel-defense"); }
        },
        {
          id: "def-prompt-armor",
          title: "Prompt Armor & Neutralization",
          category: "Defense Actions",
          badge: "Defense",
          description: "Rewrites dangerous jailbreak commands into safe analytical summaries",
          keywords: ["prompt armor", "neutralization", "rewriting", "jailbreak", "safe"],
          action: function () { switchToPanel("panel-defense"); }
        },
        {
          id: "def-quarantine-policy",
          title: "Automated Quarantine Policy",
          category: "Defense Actions",
          badge: "Policy",
          description: "Isolates high-confidence injection attempts into analyst review queue before LLM dispatch",
          keywords: ["quarantine", "isolation", "policy", "high risk", "block"],
          action: function () { switchToPanel("panel-defense"); }
        },
        {
          id: "def-interactive-console",
          title: "Interactive Defense Test Console",
          category: "Defense Actions",
          badge: "Console",
          description: "Test prompt transformations and defense pipeline actions against live sample attacks",
          keywords: ["defense console", "transformation test", "interactive defense", "test payload"],
          action: function () {
            switchToPanel("panel-defense");
            const c = document.getElementById("def-console-prompt");
            if (c) c.focus();
          }
        },

        // 4. Reports & Export Features
        {
          id: "rep-csv-export",
          title: "SOC Telemetry Export (CSV)",
          category: "Reports & Export",
          badge: "Export",
          description: "Export all historical security events, detection layers, and defense decisions to CSV",
          keywords: ["csv export", "soc export", "download telemetry", "audit log csv"],
          action: function () {
            switchToPanel("panel-reports");
            const b = document.getElementById("btn-export-csv");
            if (b) b.scrollIntoView({ block: "center" });
          }
        },
        {
          id: "rep-json-export",
          title: "SOC Telemetry Export (JSON)",
          category: "Reports & Export",
          badge: "Export",
          description: "Download machine-readable JSON telemetry records with full forensic metadata",
          keywords: ["json export", "soc export json", "structured telemetry", "forensics json"],
          action: function () {
            switchToPanel("panel-reports");
            const b = document.getElementById("btn-export-json");
            if (b) b.scrollIntoView({ block: "center" });
          }
        },
        {
          id: "rep-retention-config",
          title: "Telemetry Storage & Retention",
          category: "Reports & Export",
          badge: "Config",
          description: "Inspect SQLite telemetry database status, prune policies, and storage limits",
          keywords: ["retention", "storage", "pruning", "sqlite", "telemetry db", "database"],
          action: function () { switchToPanel("panel-reports"); }
        },

        // 5. Model Governance Information
        {
          id: "gov-hash-manifest",
          title: "Cryptographic SHA-256 Baseline Manifest",
          category: "Model Governance",
          badge: "Governance",
          description: "Verify 5 protected baseline hashes: pipeline, model manifest, split manifest, test split, threshold",
          keywords: ["sha256", "hashes", "cryptographic", "baseline manifest", "integrity", "vault"],
          action: function () { switchToPanel("panel-governance"); }
        },
        {
          id: "gov-held-out-split",
          title: "Held-Out Test Split Isolation",
          category: "Model Governance",
          badge: "Governance",
          description: "Integrity verification of the 110-sample held-out evaluation test set (SHA-256 ac08...)",
          keywords: ["held out", "test split", "110 samples", "isolation", "split manifest"],
          action: function () { switchToPanel("panel-governance"); }
        },
        {
          id: "gov-decision-threshold",
          title: "Decision Threshold Policy (0.50)",
          category: "Model Governance",
          badge: "Governance",
          description: "Calibrated operating threshold (0.50) governing model baseline classification",
          keywords: ["threshold", "0.50", "policy", "calibration", "decision threshold"],
          action: function () { switchToPanel("panel-governance"); }
        },
        {
          id: "gov-baseline-state",
          title: "Model Baseline: UNAPPROVED_RESEARCH_BASELINE",
          category: "Model Governance",
          badge: "Governance",
          description: "Authoritative machine learning baseline model governance and trust state",
          keywords: ["unapproved baseline", "research baseline", "trust model", "approval state"],
          action: function () { switchToPanel("panel-governance"); }
        },

        // 6. Context Scanner & System Prompt Auditor Features
        {
          id: "ctx-canary-probing",
          title: "Canary Token Leak Probing",
          category: "Context & Auditor",
          badge: "Tool",
          description: "Injects synthetic canary tokens into conversation context to verify boundary isolation",
          keywords: ["canary", "token leak", "probing", "canary tracking", "context scanner"],
          action: function () { switchToPanel("panel-context"); }
        },
        {
          id: "ctx-multi-turn-audit",
          title: "Multi-Turn Context Boundary Scanner",
          category: "Context & Auditor",
          badge: "Tool",
          description: "Scans conversation history for incremental jailbreak priming and instruction drift",
          keywords: ["multi-turn", "history", "priming", "drift", "conversation scanner"],
          action: function () { switchToPanel("panel-context"); }
        },
        {
          id: "aud-prompt-auditor",
          title: "System Prompt Security Auditor",
          category: "Context & Auditor",
          badge: "Tool",
          description: "Automated vulnerability scanner evaluating system prompt boundary defense",
          keywords: ["system prompt auditor", "vulnerability scan", "instruction audit", "boundary score"],
          action: function () { switchToPanel("panel-auditor"); }
        }
      ];

      // Add dynamic Threat Catalog entries if loaded
      if (window.__threatCatalogData && Array.isArray(window.__threatCatalogData)) {
        window.__threatCatalogData.forEach(function (cat) {
          items.push({
            id: "cat-" + cat.rule_id,
            title: cat.rule_id + ": " + cat.name,
            category: "Threat Intelligence",
            badge: "Threat " + (cat.severity ? cat.severity.toUpperCase() : "RULE"),
            description: cat.description,
            keywords: [cat.rule_id.toLowerCase(), cat.name.toLowerCase(), (cat.threat_family || "").toLowerCase(), (cat.layer || "").toLowerCase()],
            action: function () {
              switchToPanel("panel-catalog");
              const catSearch = document.getElementById("cat-search-input");
              if (catSearch) {
                catSearch.value = cat.rule_id;
                if (typeof fetchThreatCatalog === "function") fetchThreatCatalog();
              }
            }
          });
        });
      }

      // Add dynamic SOC events if loaded
      if (window.__lastSocEvents && Array.isArray(window.__lastSocEvents)) {
        window.__lastSocEvents.forEach(function (ev) {
          items.push({
            id: "soc-" + ev.event_id,
            title: "SOC Event: " + ev.event_id,
            category: "SOC Telemetry",
            badge: ev.outcome || "EVENT",
            description: "Rules: " + (ev.matched_rule_ids && ev.matched_rule_ids.length ? ev.matched_rule_ids.join(", ") : "None") + " | Action: " + (ev.defense_action || "ALLOW"),
            keywords: [ev.event_id.toLowerCase(), (ev.outcome || "").toLowerCase(), (ev.defense_action || "").toLowerCase()].concat((ev.matched_rule_ids || []).map(r => r.toLowerCase())),
            action: function () {
              switchToPanel("panel-soc");
              const table = document.getElementById("threat-table-wrapper");
              if (table) table.scrollIntoView({ block: "start" });
            }
          });
        });
      }

      // Add dynamic IR items if loaded
      if (window.__lastIrItems && Array.isArray(window.__lastIrItems)) {
        window.__lastIrItems.forEach(function (it) {
          items.push({
            id: "ir-" + it.item_id,
            title: "IR Item: " + it.item_id,
            category: "Incident Response",
            badge: it.status || "PENDING",
            description: "Severity: " + (it.severity || "MEDIUM") + " | Decision: " + (it.decision || "PENDING_REVIEW"),
            keywords: [it.item_id.toLowerCase(), (it.status || "").toLowerCase(), (it.severity || "").toLowerCase()],
            action: function () {
              switchToPanel("panel-ir");
              const irTable = document.getElementById("ir-table-wrapper");
              if (irTable) irTable.scrollIntoView({ block: "start" });
            }
          });
        });
      }

      return items;
    }

    function appendHighlightedText(container, text, query) {
      if (!query || !text) {
        container.appendChild(document.createTextNode(text || ""));
        return;
      }
      const q = query.toLowerCase();
      const lowerText = text.toLowerCase();
      let startIdx = 0;
      let matchIdx = lowerText.indexOf(q, startIdx);

      if (matchIdx === -1) {
        container.appendChild(document.createTextNode(text));
        return;
      }

      while (matchIdx !== -1) {
        if (matchIdx > startIdx) {
          container.appendChild(document.createTextNode(text.substring(startIdx, matchIdx)));
        }
        const span = document.createElement("mark");
        span.className = "search-highlight";
        span.textContent = text.substring(matchIdx, matchIdx + q.length);
        container.appendChild(span);

        startIdx = matchIdx + q.length;
        matchIdx = lowerText.indexOf(q, startIdx);
      }

      if (startIdx < text.length) {
        container.appendChild(document.createTextNode(text.substring(startIdx)));
      }
    }

    function getCategoryIconSvg(category) {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("width", "14");
      svg.setAttribute("height", "14");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("fill", "none");
      svg.setAttribute("stroke", "currentColor");
      svg.setAttribute("stroke-width", "2");
      svg.setAttribute("stroke-linecap", "round");
      svg.setAttribute("stroke-linejoin", "round");

      if (category === "Workspaces") {
        const r1 = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r1.setAttribute("x", "3"); r1.setAttribute("y", "3"); r1.setAttribute("width", "7"); r1.setAttribute("height", "7");
        const r2 = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r2.setAttribute("x", "14"); r2.setAttribute("y", "3"); r2.setAttribute("width", "7"); r2.setAttribute("height", "7");
        const r3 = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r3.setAttribute("x", "14"); r3.setAttribute("y", "14"); r3.setAttribute("width", "7"); r3.setAttribute("height", "7");
        const r4 = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r4.setAttribute("x", "3"); r4.setAttribute("y", "14"); r4.setAttribute("width", "7"); r4.setAttribute("height", "7");
        svg.appendChild(r1); svg.appendChild(r2); svg.appendChild(r3); svg.appendChild(r4);
      } else if (category === "Detection Features") {
        const c = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        c.setAttribute("cx", "12"); c.setAttribute("cy", "12"); c.setAttribute("r", "10");
        const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l1.setAttribute("x1", "22"); l1.setAttribute("y1", "12"); l1.setAttribute("x2", "18"); l1.setAttribute("y2", "12");
        const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l2.setAttribute("x1", "6"); l2.setAttribute("y1", "12"); l2.setAttribute("x2", "2"); l2.setAttribute("y2", "12");
        const l3 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l3.setAttribute("x1", "12"); l3.setAttribute("y1", "6"); l3.setAttribute("x2", "12"); l3.setAttribute("y2", "2");
        const l4 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l4.setAttribute("x1", "12"); l4.setAttribute("y1", "22"); l4.setAttribute("x2", "12"); l4.setAttribute("y2", "18");
        svg.appendChild(c); svg.appendChild(l1); svg.appendChild(l2); svg.appendChild(l3); svg.appendChild(l4);
      } else if (category === "Defense Actions") {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p.setAttribute("d", "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z");
        svg.appendChild(p);
      } else if (category === "Threat Intelligence") {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p.setAttribute("d", "M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z");
        svg.appendChild(p);
      } else if (category === "SOC Telemetry") {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
        p.setAttribute("points", "22 12 18 12 15 21 9 3 6 12 2 12");
        svg.appendChild(p);
      } else if (category === "Incident Response") {
        const p1 = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p1.setAttribute("d", "M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z");
        const l1 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l1.setAttribute("x1", "12"); l1.setAttribute("y1", "9"); l1.setAttribute("x2", "12"); l1.setAttribute("y2", "13");
        const l2 = document.createElementNS("http://www.w3.org/2000/svg", "line");
        l2.setAttribute("x1", "12"); l2.setAttribute("y1", "17"); l2.setAttribute("x2", "12.01"); l2.setAttribute("y2", "17");
        svg.appendChild(p1); svg.appendChild(l1); svg.appendChild(l2);
      } else if (category === "Model Governance") {
        const r = document.createElementNS("http://www.w3.org/2000/svg", "rect");
        r.setAttribute("x", "3"); r.setAttribute("y", "11"); r.setAttribute("width", "18"); r.setAttribute("height", "11"); r.setAttribute("rx", "2"); r.setAttribute("ry", "2");
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p.setAttribute("d", "M7 11V7a5 5 0 0 1 10 0v4");
        svg.appendChild(r); svg.appendChild(p);
      } else {
        const p = document.createElementNS("http://www.w3.org/2000/svg", "path");
        p.setAttribute("d", "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z");
        const l = document.createElementNS("http://www.w3.org/2000/svg", "polyline");
        l.setAttribute("points", "14 2 14 8 20 8");
        svg.appendChild(p); svg.appendChild(l);
      }

      return svg;
    }

    function executeGlobalSearch(rawQuery) {
      const dropdown = document.getElementById("global-search-dropdown");
      const bar = document.getElementById("global-search-bar");
      if (!dropdown || !bar) return;

      dropdown.replaceChildren();
      globalSearchActiveIndex = -1;
      currentRenderedResults = [];

      const query = (rawQuery || "").trim().toLowerCase();

      if (query.length === 0) {
        renderEmptySearchSuggestions(dropdown);
        dropdown.hidden = false;
        bar.setAttribute("aria-expanded", "true");
        return;
      }

      const allItems = getSearchIndex();
      const scoredItems = [];

      allItems.forEach(function (item) {
        let score = 0;
        const lowerTitle = item.title.toLowerCase();
        const lowerDesc = item.description.toLowerCase();
        const lowerCat = item.category.toLowerCase();
        const lowerId = item.id.toLowerCase();

        if (lowerTitle === query || lowerId === query) {
          score += 50;
        } else if (lowerTitle.startsWith(query)) {
          score += 30;
        } else if (lowerTitle.includes(query)) {
          score += 20;
        }

        if (lowerId.includes(query)) score += 15;
        if (lowerCat.includes(query)) score += 10;

        item.keywords.forEach(function (kw) {
          if (kw === query) score += 25;
          else if (kw.startsWith(query)) score += 15;
          else if (kw.includes(query)) score += 8;
        });

        if (lowerDesc.includes(query)) score += 5;

        if (score > 0) {
          scoredItems.push({ item: item, score: score });
        }
      });

      scoredItems.sort(function (a, b) {
        return b.score - a.score;
      });

      if (scoredItems.length === 0) {
        renderNoResultsFound(dropdown, rawQuery);
        dropdown.hidden = false;
        bar.setAttribute("aria-expanded", "true");
        return;
      }

      // Group top matches by category
      const topMatches = scoredItems.slice(0, 10).map(s => s.item);
      currentRenderedResults = topMatches;

      const grouped = {};
      topMatches.forEach(function (it) {
        if (!grouped[it.category]) grouped[it.category] = [];
        grouped[it.category].push(it);
      });

      let itemIndex = 0;
      Object.keys(grouped).forEach(function (cat) {
        const groupWrap = document.createElement("div");
        groupWrap.className = "search-dropdown-group";

        const groupHeader = document.createElement("div");
        groupHeader.className = "search-group-header";
        const iconSvg = getCategoryIconSvg(cat);
        groupHeader.appendChild(iconSvg);
        const headerText = document.createElement("span");
        headerText.textContent = cat;
        groupHeader.appendChild(headerText);
        groupWrap.appendChild(groupHeader);

        grouped[cat].forEach(function (it) {
          const thisIndex = itemIndex++;
          const row = document.createElement("div");
          row.className = "search-result-item";
          row.setAttribute("role", "option");
          row.setAttribute("id", "search-item-" + it.id);
          row.setAttribute("data-index", String(thisIndex));

          // Icon wrap
          const iconWrap = document.createElement("div");
          iconWrap.className = "search-item-icon-wrap";
          iconWrap.appendChild(getCategoryIconSvg(cat));
          row.appendChild(iconWrap);

          // Content
          const content = document.createElement("div");
          content.className = "search-item-content";

          const titleRow = document.createElement("div");
          titleRow.className = "search-item-title-row";

          const titleEl = document.createElement("span");
          titleEl.className = "search-item-title";
          appendHighlightedText(titleEl, it.title, query);
          titleRow.appendChild(titleEl);

          const badgeEl = document.createElement("span");
          badgeEl.className = "search-item-badge";
          badgeEl.textContent = it.badge;
          titleRow.appendChild(badgeEl);

          content.appendChild(titleRow);

          const descEl = document.createElement("div");
          descEl.className = "search-item-desc";
          appendHighlightedText(descEl, it.description, query);
          content.appendChild(descEl);

          row.appendChild(content);

          const arrow = document.createElement("span");
          arrow.className = "search-item-arrow";
          arrow.textContent = "↵";
          row.appendChild(arrow);

          row.addEventListener("mouseenter", function () {
            globalSearchActiveIndex = thisIndex;
            updateActiveResultItem();
          });

          row.addEventListener("click", function () {
            closeGlobalSearch();
            if (typeof it.action === "function") it.action();
          });

          groupWrap.appendChild(row);
        });

        dropdown.appendChild(groupWrap);
      });

      // Footer hint
      const footer = document.createElement("div");
      footer.className = "search-footer-hint";
      const hintL = document.createElement("span");
      hintL.textContent = "↑ ↓ to navigate • ↵ to select • esc to close";
      const hintR = document.createElement("span");
      hintR.textContent = topMatches.length + " results found";
      footer.appendChild(hintL);
      footer.appendChild(hintR);
      dropdown.appendChild(footer);

      dropdown.hidden = false;
      bar.setAttribute("aria-expanded", "true");

      if (currentRenderedResults.length > 0) {
        globalSearchActiveIndex = 0;
        updateActiveResultItem();
      }
    }

    function renderEmptySearchSuggestions(dropdown) {
      const allItems = getSearchIndex();
      // Select 5 popular destinations
      const quickDestIds = ["ws-overview", "ws-detection", "ws-defense", "ws-catalog", "ws-ir", "ws-governance"];
      const suggestions = allItems.filter(it => quickDestIds.includes(it.id));
      currentRenderedResults = suggestions;

      const groupWrap = document.createElement("div");
      groupWrap.className = "search-dropdown-group";

      const groupHeader = document.createElement("div");
      groupHeader.className = "search-group-header";
      groupHeader.textContent = "Suggested Destinations & Quick Actions";
      groupWrap.appendChild(groupHeader);

      suggestions.forEach(function (it, idx) {
        const row = document.createElement("div");
        row.className = "search-result-item";
        row.setAttribute("role", "option");
        row.setAttribute("id", "search-item-" + it.id);
        row.setAttribute("data-index", String(idx));

        const iconWrap = document.createElement("div");
        iconWrap.className = "search-item-icon-wrap";
        iconWrap.appendChild(getCategoryIconSvg(it.category));
        row.appendChild(iconWrap);

        const content = document.createElement("div");
        content.className = "search-item-content";

        const titleRow = document.createElement("div");
        titleRow.className = "search-item-title-row";

        const titleEl = document.createElement("span");
        titleEl.className = "search-item-title";
        titleEl.textContent = it.title;
        titleRow.appendChild(titleEl);

        const badgeEl = document.createElement("span");
        badgeEl.className = "search-item-badge";
        badgeEl.textContent = it.badge;
        titleRow.appendChild(badgeEl);

        content.appendChild(titleRow);

        const descEl = document.createElement("div");
        descEl.className = "search-item-desc";
        descEl.textContent = it.description;
        content.appendChild(descEl);

        row.appendChild(content);

        const arrow = document.createElement("span");
        arrow.className = "search-item-arrow";
        arrow.textContent = "↵";
        row.appendChild(arrow);

        row.addEventListener("mouseenter", function () {
          globalSearchActiveIndex = idx;
          updateActiveResultItem();
        });

        row.addEventListener("click", function () {
          closeGlobalSearch();
          if (typeof it.action === "function") it.action();
        });

        groupWrap.appendChild(row);
      });

      dropdown.appendChild(groupWrap);

      const footer = document.createElement("div");
      footer.className = "search-footer-hint";
      const hintL = document.createElement("span");
      hintL.textContent = "Type to search workspaces, features, rules, or telemetry";
      const hintR = document.createElement("span");
      hintR.textContent = "Ctrl+K";
      footer.appendChild(hintL);
      footer.appendChild(hintR);
      dropdown.appendChild(footer);
    }

    function renderNoResultsFound(dropdown, rawQuery) {
      const wrap = document.createElement("div");
      wrap.className = "search-empty-state";

      const icon = document.createElement("div");
      icon.className = "search-empty-icon";
      icon.textContent = "🔍";
      wrap.appendChild(icon);

      const title = document.createElement("div");
      title.className = "search-empty-title";
      title.textContent = 'No results found for "' + rawQuery + '"';
      wrap.appendChild(title);

      const desc = document.createElement("div");
      desc.className = "search-empty-desc";
      desc.textContent = "Try searching for a workspace name (e.g., 'Overview', 'SOC'), rule ID (e.g., 'PG-INJ-001'), or action (e.g., 'Quarantine', 'Export').";
      wrap.appendChild(desc);

      dropdown.appendChild(wrap);
    }
"""

# Place search_impl right after applyTheme
apply_theme_target = """      const select = document.getElementById("settings-theme-select");
      if (select && select.value !== normalized) {
        select.value = normalized;
      }
    }"""
apply_theme_repl = """      const select = document.getElementById("settings-theme-select");
      if (select && select.value !== normalized) {
        select.value = normalized;
      }
    }
""" + search_impl

if apply_theme_target not in content:
    raise RuntimeError("Could not find apply_theme_target in index.html")
content = content.replace(apply_theme_target, apply_theme_repl, 1)

# 14. Call initGlobalSearch in DOMContentLoaded
dom_target = """    document.addEventListener("DOMContentLoaded", function () {
      initTheme();"""
dom_repl = """    document.addEventListener("DOMContentLoaded", function () {
      initTheme();
      initGlobalSearch();
      fetchIrSummary();"""

if dom_target not in content:
    raise RuntimeError("Could not find dom_target in index.html")
content = content.replace(dom_target, dom_repl, 1)

# Write updated index.html
with open(INDEX_PATH, "w", encoding="utf-8") as f:
    f.write(content)

print("SUCCESS: index.html updated successfully with enterprise header and global search!")
