import sys

sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    html = f.read()

# ── 1. CSS REPLACEMENT: Sidebar and Shell CSS ──────────────────────────────
old_css_sidebar = """    .shell {
      display: grid;
      grid-template-columns: 232px minmax(0, 1fr);
      gap: 1.35rem;
      width: min(100% - 2.5rem, 1580px);
      margin: 0 auto;
      padding: 1.25rem 0;
    }

    /* ──────────────────────────────────────────────────────────────────
       SIDEBAR
       ────────────────────────────────────────────────────────────────── */
    .sidebar {
      position: sticky;
      top: 1.25rem;
      display: flex;
      height: calc(100vh - 2.5rem);
      min-height: 620px;
      flex-direction: column;
      padding: 1.1rem .85rem;
      border: 1px solid #263c56;
      border-radius: var(--radius-xl);
      background: linear-gradient(160deg, var(--surface), var(--bg-elevated) 78%);
      box-shadow: 0 18px 48px #00000024;
    }

    .sidebar .brand {
      display: flex;
      align-items: center;
      gap: .7rem;
      padding: .15rem .35rem 1.3rem;
      text-decoration: none;
      color: inherit;
    }

    .brand-mark {
      display: grid;
      width: 2.45rem;
      height: 2.45rem;
      place-items: center;
      border: 1px solid #8ac9ff45;
      border-radius: .7rem;
      color: #e9fbff;
      background: linear-gradient(145deg, #2c78bd, #2448a0 80%);
      box-shadow: 0 8px 26px #2469bb35, inset 0 1px #ffffff29;
      font-size: 1rem;
      font-weight: 800;
      letter-spacing: -.06em;
      flex-shrink: 0;
    }

    .brand-name {
      margin: 0;
      font-size: .98rem;
      font-weight: 750;
      letter-spacing: -.025em;
      color: var(--text-primary);
    }

    .brand-caption {
      margin: .15rem 0 0;
      color: var(--text-muted);
      font-size: .72rem;
    }

    .nav-label {
      margin: 1.1rem .55rem .55rem;
      color: #92a8c2;
      font-size: .64rem;
      font-weight: 750;
      letter-spacing: .13em;
      text-transform: uppercase;
    }

    .primary-nav {
      display: grid;
      gap: var(--space-xs);
    }

    .nav-tab {
      display: flex;
      min-height: 2.7rem;
      align-items: center;
      gap: .7rem;
      padding: .62rem .7rem;
      border: 1px solid transparent;
      border-radius: var(--radius-md);
      color: #c2d0e2;
      background: transparent;
      font-family: inherit;
      font-size: .82rem;
      font-weight: 650;
      text-align: left;
      cursor: pointer;
      transition: border-color var(--duration-fast), background var(--duration-fast);
    }

    .nav-tab:hover {
      border-color: #314a68;
      background: var(--surface-hover);
    }

    .nav-tab[aria-selected="true"] {
      border-color: var(--border-active);
      color: #e8faff;
      background: linear-gradient(110deg, #174259, #17314a);
      box-shadow: inset 2px 0 var(--cyan);
    }

    .nav-glyph {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 1.35rem;
      height: 1.35rem;
      color: var(--cyan-soft);
      flex-shrink: 0;
    }

    .sidebar-footer {
      margin-top: auto;
      padding: .85rem;
      border: 1px solid #344960;
      border-radius: .7rem;
      color: #b8c9dd;
      background: var(--bg-elevated);
      font-size: .72rem;
      line-height: 1.55;
    }

    .sidebar-footer strong {
      display: block;
      margin-bottom: .2rem;
      color: #dce9f8;
    }"""

new_css_sidebar = """    .shell {
      display: grid;
      grid-template-columns: 240px minmax(0, 1fr);
      gap: 1.35rem;
      width: min(100% - 2rem, 1600px);
      max-width: 100%;
      margin: 0 auto;
      padding: 1.25rem 0;
      box-sizing: border-box;
    }

    /* ──────────────────────────────────────────────────────────────────
       SIDEBAR (Three Independent Regions: Header, Navigation, Footer)
       ────────────────────────────────────────────────────────────────── */
    .sidebar {
      position: sticky;
      top: 1.25rem;
      display: flex;
      flex-direction: column;
      height: calc(100vh - 2.5rem);
      max-height: calc(100vh - 2.5rem);
      min-height: 0;
      padding: 1rem 0.85rem;
      border: 1px solid var(--border-card);
      border-radius: var(--radius-xl);
      background: linear-gradient(160deg, var(--surface), var(--bg-elevated) 78%);
      box-shadow: var(--shadow-card);
      box-sizing: border-box;
      overflow: hidden;
      z-index: 50;
    }

    .sidebar-header {
      flex: 0 0 auto;
      margin-bottom: 0.25rem;
    }

    .sidebar .brand {
      display: flex;
      align-items: center;
      gap: .7rem;
      padding: .15rem .35rem .75rem;
      text-decoration: none;
      color: inherit;
      border-bottom: 1px solid var(--border-subtle);
    }

    .brand-mark {
      display: grid;
      width: 2.35rem;
      height: 2.35rem;
      place-items: center;
      border: 1px solid #8ac9ff45;
      border-radius: .7rem;
      color: #e9fbff;
      background: linear-gradient(145deg, #2c78bd, #2448a0 80%);
      box-shadow: 0 8px 26px #2469bb35, inset 0 1px #ffffff29;
      font-size: 1rem;
      font-weight: 800;
      letter-spacing: -.06em;
      flex-shrink: 0;
    }

    .brand-name {
      margin: 0;
      font-size: .95rem;
      font-weight: 750;
      letter-spacing: -.025em;
      color: var(--text-primary);
    }

    .brand-caption {
      margin: .1rem 0 0;
      color: var(--text-muted);
      font-size: .7rem;
    }

    .sidebar-nav-wrap {
      flex: 1 1 auto;
      min-height: 0;
      overflow-y: auto;
      overflow-x: hidden;
      margin: 0.25rem 0 0.5rem;
      padding-right: 0.25rem;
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
      margin: 0.65rem 0.45rem 0.2rem;
      color: var(--text-dim);
      font-size: 0.64rem;
      font-weight: 750;
      letter-spacing: 0.1em;
      text-transform: uppercase;
      user-select: none;
    }
    .nav-group-label:first-child {
      margin-top: 0.35rem;
    }

    .primary-nav {
      display: flex;
      flex-direction: column;
      gap: 0.2rem;
    }

    .nav-tab {
      display: flex;
      min-height: 2.35rem;
      align-items: center;
      gap: .65rem;
      padding: .48rem .65rem;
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
      transition: border-color var(--duration-fast), background var(--duration-fast), color var(--duration-fast);
    }

    .nav-tab:hover {
      border-color: var(--border-card);
      background: var(--surface-hover);
      color: var(--text-primary);
    }

    .nav-tab[aria-selected="true"] {
      border-color: var(--border-active);
      color: var(--cyan-text);
      background: linear-gradient(110deg, rgba(87, 216, 232, 0.12), rgba(36, 72, 160, 0.2));
      box-shadow: inset 3px 0 var(--cyan);
      font-weight: 700;
    }

    .nav-glyph {
      display: flex;
      align-items: center;
      justify-content: center;
      width: 1.25rem;
      height: 1.25rem;
      color: var(--cyan-soft);
      flex-shrink: 0;
    }

    .sidebar-footer {
      flex: 0 0 auto;
      margin-top: auto;
      padding: .75rem .85rem;
      border: 1px solid var(--border-subtle);
      border-radius: var(--radius-md);
      color: var(--text-muted);
      background: var(--surface-input);
      font-size: .72rem;
      line-height: 1.45;
      box-sizing: border-box;
    }

    .sidebar-footer strong {
      display: block;
      margin-bottom: .2rem;
      color: var(--text-primary);
      font-size: .76rem;
      font-weight: 700;
    }"""

assert old_css_sidebar in html, "Could not find old_css_sidebar in html!"
html = html.replace(old_css_sidebar, new_css_sidebar, 1)
print("Replaced CSS sidebar styles successfully!")

# ── 2. HTML REPLACEMENT: Sidebar Structure ────────────────────────────────
old_html_sidebar = """    <nav class="sidebar" aria-label="Main navigation">
      <a class="brand" href="/" aria-label="PromptGuard AI — Home">
        <div class="brand-mark" aria-hidden="true">P</div>
        <div>
          <p class="brand-name">PromptGuard AI</p>
          <p class="brand-caption">Prompt security workspace</p>
        </div>
      </a>

      <p class="nav-label" id="nav-label">Navigation</p>

      <div class="primary-nav" role="tablist" aria-labelledby="nav-label">
        <button class="nav-tab" role="tab" id="tab-overview" aria-controls="panel-overview" aria-selected="true">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <rect x="1" y="1" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
              <rect x="9" y="1" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
              <rect x="1" y="9" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
              <rect x="9" y="9" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
            </svg>
          </span>
          Overview
        </button>
        <button class="nav-tab" role="tab" id="tab-detection" aria-controls="panel-detection" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <circle cx="7" cy="7" r="5.3" stroke="currentColor" stroke-width="1.3" />
              <line x1="11" y1="11" x2="14.5" y2="14.5" stroke="currentColor" stroke-width="1.3"
                stroke-linecap="round" />
            </svg>
          </span>
          Detection Center
        </button>
        <button class="nav-tab" role="tab" id="tab-defense" aria-controls="panel-defense" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M8 1.5L2.5 4v4c0 3.5 2.5 5.5 5.5 6.5 3-1 5.5-3 5.5-6.5V4L8 1.5z" stroke="currentColor"
                stroke-width="1.3" stroke-linejoin="round" />
            </svg>
          </span>
          Defense Center
        </button>
        <button class="nav-tab" role="tab" id="tab-deep" aria-controls="panel-deep" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M3 3h10v10H3z" stroke="currentColor" stroke-width="1.3" rx="1.5" />
              <line x1="5.5" y1="6" x2="10.5" y2="6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              <line x1="5.5" y1="8.5" x2="10.5" y2="8.5" stroke="currentColor" stroke-width="1.2"
                stroke-linecap="round" />
              <line x1="5.5" y1="11" x2="8.5" y2="11" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
            </svg>
          </span>
          Deep Analysis
        </button>
        <button class="nav-tab" role="tab" id="tab-soc" aria-controls="panel-soc" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.3" />
              <circle cx="8" cy="8" r="2.5" stroke="currentColor" stroke-width="1.2" />
              <line x1="8" y1="2" x2="8" y2="5" stroke="currentColor" stroke-width="1.2" />
              <line x1="8" y1="11" x2="8" y2="14" stroke="currentColor" stroke-width="1.2" />
              <line x1="2" y1="8" x2="5" y2="8" stroke="currentColor" stroke-width="1.2" />
              <line x1="11" y1="8" x2="14" y2="8" stroke="currentColor" stroke-width="1.2" />
            </svg>
          </span>
          SOC Monitoring
        </button>
        <button class="nav-tab" role="tab" id="tab-feedback" aria-controls="panel-feedback" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M4 2.5h8a1.5 1.5 0 011.5 1.5v7a1.5 1.5 0 01-1.5 1.5H6.5L3 14.5v-10.5A1.5 1.5 0 014 2.5z"
                stroke="currentColor" stroke-width="1.3" />
              <line x1="5.5" y1="6" x2="10.5" y2="6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              <line x1="5.5" y1="8.5" x2="9" y2="8.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
            </svg>
          </span>
          Feedback &amp; Review
        </button>
        <button class="nav-tab" role="tab" id="tab-context" aria-controls="panel-context" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <rect x="2" y="2" width="12" height="12" rx="2" stroke="currentColor" stroke-width="1.3" />
              <line x1="2" y1="8" x2="14" y2="8" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 2" />
              <line x1="8" y1="2" x2="8" y2="14" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 2" />
            </svg>
          </span>
          Context Scanner
        </button>
        <button class="nav-tab" role="tab" id="tab-auditor" aria-controls="panel-auditor" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M8 1.5L2.5 4v4.5c0 3.5 2.5 5.5 5.5 6 3-.5 5.5-2.5 5.5-6V4L8 1.5z" stroke="currentColor" stroke-width="1.3" />
              <circle cx="8" cy="8" r="2" stroke="currentColor" stroke-width="1.2" />
              <line x1="8" y1="10" x2="8" y2="12" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
            </svg>
          </span>
          Prompt Auditor
        </button>
        <button class="nav-tab" role="tab" id="tab-catalog" aria-controls="panel-catalog" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M3 2.5h10a1 1 0 011 1v9a1 1 0 01-1 1H3a1 1 0 01-1-1v-9a1 1 0 011-1z" stroke="currentColor" stroke-width="1.3" />
              <line x1="2" y1="6" x2="14" y2="6" stroke="currentColor" stroke-width="1.2" />
              <line x1="5" y1="9" x2="11" y2="9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              <line x1="5" y1="11.5" x2="9" y2="11.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
            </svg>
          </span>
          Threat Catalog
        </button>
        <button class="nav-tab" role="tab" id="tab-ir" aria-controls="panel-ir" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
              <circle cx="8" cy="8" r="3" stroke="currentColor" stroke-width="1.2"/>
            </svg>
          </span>
          Incident Response
        </button>
        <button class="nav-tab" role="tab" id="tab-defense-lab" aria-controls="panel-defense-lab" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M2 13.5h12M4.5 13.5V7a3.5 3.5 0 117 0v6.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
              <circle cx="8" cy="7" r="1.5" stroke="currentColor" stroke-width="1.2"/>
            </svg>
          </span>
          Defense Lab
        </button>
        <button class="nav-tab" role="tab" id="tab-xai" aria-controls="panel-xai" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.3"/>
              <path d="M8 5v3l2 2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
            </svg>
          </span>
          XAI Studio
        </button>
        <button class="nav-tab" role="tab" id="tab-governance" aria-controls="panel-governance" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <rect x="3" y="6" width="10" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/>
              <path d="M5.5 6V4.5a2.5 2.5 0 015 0V6" stroke="currentColor" stroke-width="1.3"/>
            </svg>
          </span>
          Model Vault
        </button>
        <button class="nav-tab" role="tab" id="tab-reports" aria-controls="panel-reports" aria-selected="false">
          <span class="nav-glyph" aria-hidden="true">
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M3.5 2.5h6l3.5 3.5v7.5a1 1 0 01-1 1h-8.5a1 1 0 01-1-1v-10a1 1 0 011-1z" stroke="currentColor" stroke-width="1.3"/>
              <path d="M9.5 2.5v3.5h3.5M6 8.5h4M6 11h4" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>
            </svg>
          </span>
          Reports &amp; Export
        </button>

      </div>

      <div class="sidebar-footer" aria-label="System information">
        <strong>Local Prototype</strong>
        PromptGuard AI runs entirely on this device. No text is sent to external services. The rule-based detector
        checks a small set of known patterns.
      </div>
    </nav>"""

new_html_sidebar = """    <nav class="sidebar" id="app-sidebar" aria-label="Main navigation">
      <!-- ── Region A: Brand Header ──────────────────────────────── -->
      <div class="sidebar-header">
        <a class="brand" href="/" aria-label="PromptGuard AI — Home">
          <div class="brand-mark" aria-hidden="true">P</div>
          <div>
            <p class="brand-name">PromptGuard AI</p>
            <p class="brand-caption">Prompt security workspace</p>
          </div>
        </a>
      </div>

      <!-- ── Region B: Grouped, Scrollable Navigation ──────────────── -->
      <div class="sidebar-nav-wrap" id="sidebar-nav-wrap">
        <div class="primary-nav" role="tablist" aria-label="Workspaces">
          <!-- Group 1: Core Detection & Analysis -->
          <p class="nav-group-label">Core Detection &amp; Analysis</p>
          <button class="nav-tab" role="tab" id="tab-overview" aria-controls="panel-overview" aria-selected="true">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <rect x="1" y="1" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
                <rect x="9" y="1" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
                <rect x="1" y="9" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
                <rect x="9" y="9" width="6" height="6" rx="1.5" stroke="currentColor" stroke-width="1.3" />
              </svg>
            </span>
            Overview
          </button>
          <button class="nav-tab" role="tab" id="tab-detection" aria-controls="panel-detection" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <circle cx="7" cy="7" r="5.3" stroke="currentColor" stroke-width="1.3" />
                <line x1="11" y1="11" x2="14.5" y2="14.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" />
              </svg>
            </span>
            Detection Center
          </button>
          <button class="nav-tab" role="tab" id="tab-context" aria-controls="panel-context" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <rect x="2" y="2" width="12" height="12" rx="2" stroke="currentColor" stroke-width="1.3" />
                <line x1="2" y1="8" x2="14" y2="8" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 2" />
                <line x1="8" y1="2" x2="8" y2="14" stroke="currentColor" stroke-width="1.2" stroke-dasharray="2 2" />
              </svg>
            </span>
            Context Scanner
          </button>
          <button class="nav-tab" role="tab" id="tab-deep" aria-controls="panel-deep" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M3 3h10v10H3z" stroke="currentColor" stroke-width="1.3" rx="1.5" />
                <line x1="5.5" y1="6" x2="10.5" y2="6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
                <line x1="5.5" y1="8.5" x2="10.5" y2="8.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
                <line x1="5.5" y1="11" x2="8.5" y2="11" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              </svg>
            </span>
            Deep Analysis
          </button>

          <!-- Group 2: Defense & Intelligence -->
          <p class="nav-group-label">Defense &amp; Intelligence</p>
          <button class="nav-tab" role="tab" id="tab-defense" aria-controls="panel-defense" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M8 1.5L2.5 4v4c0 3.5 2.5 5.5 5.5 6.5 3-1 5.5-3 5.5-6.5V4L8 1.5z" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round" />
              </svg>
            </span>
            Defense Center
          </button>
          <button class="nav-tab" role="tab" id="tab-defense-lab" aria-controls="panel-defense-lab" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M2 13.5h12M4.5 13.5V7a3.5 3.5 0 117 0v6.5" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
                <circle cx="8" cy="7" r="1.5" stroke="currentColor" stroke-width="1.2"/>
              </svg>
            </span>
            Defense Lab
          </button>
          <button class="nav-tab" role="tab" id="tab-catalog" aria-controls="panel-catalog" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M3 2.5h10a1 1 0 011 1v9a1 1 0 01-1 1H3a1 1 0 01-1-1v-9a1 1 0 011-1z" stroke="currentColor" stroke-width="1.3" />
                <line x1="2" y1="6" x2="14" y2="6" stroke="currentColor" stroke-width="1.2" />
                <line x1="5" y1="9" x2="11" y2="9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
                <line x1="5" y1="11.5" x2="9" y2="11.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              </svg>
            </span>
            Threat Catalog
          </button>
          <button class="nav-tab" role="tab" id="tab-xai" aria-controls="panel-xai" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.3"/>
                <path d="M8 5v3l2 2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
              </svg>
            </span>
            XAI Studio
          </button>
          <button class="nav-tab" role="tab" id="tab-auditor" aria-controls="panel-auditor" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M4 2.5h8a1.5 1.5 0 011.5 1.5v8a1.5 1.5 0 01-1.5 1.5H4A1.5 1.5 0 012.5 12V4A1.5 1.5 0 014 2.5z" stroke="currentColor" stroke-width="1.3" />
                <circle cx="8" cy="6.5" r="1.5" stroke="currentColor" stroke-width="1.2" />
                <line x1="8" y1="10" x2="8" y2="12" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              </svg>
            </span>
            Prompt Auditor
          </button>

          <!-- Group 3: Operations & Governance -->
          <p class="nav-group-label">Operations &amp; Governance</p>
          <button class="nav-tab" role="tab" id="tab-soc" aria-controls="panel-soc" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <circle cx="8" cy="8" r="6" stroke="currentColor" stroke-width="1.3" />
                <circle cx="8" cy="8" r="2.5" stroke="currentColor" stroke-width="1.2" />
                <line x1="8" y1="2" x2="8" y2="5" stroke="currentColor" stroke-width="1.2" />
                <line x1="8" y1="11" x2="8" y2="14" stroke="currentColor" stroke-width="1.2" />
                <line x1="2" y1="8" x2="5" y2="8" stroke="currentColor" stroke-width="1.2" />
                <line x1="11" y1="8" x2="14" y2="8" stroke="currentColor" stroke-width="1.2" />
              </svg>
            </span>
            SOC Monitoring
          </button>
          <button class="nav-tab" role="tab" id="tab-ir" aria-controls="panel-ir" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M8 1.5v3M8 11.5v3M1.5 8h3M11.5 8h3" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>
                <circle cx="8" cy="8" r="3" stroke="currentColor" stroke-width="1.2"/>
              </svg>
            </span>
            Incident Response
          </button>
          <button class="nav-tab" role="tab" id="tab-feedback" aria-controls="panel-feedback" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M2.5 3h11a1 1 0 011 1v7a1 1 0 01-1 1h-7L3 14.5V12H2.5a1 1 0 01-1-1V4a1 1 0 011-1z" stroke="currentColor" stroke-width="1.3" />
                <line x1="5" y1="6.5" x2="11" y2="6.5" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
                <line x1="5" y1="9" x2="9" y2="9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" />
              </svg>
            </span>
            Feedback &amp; Review
          </button>
          <button class="nav-tab" role="tab" id="tab-governance" aria-controls="panel-governance" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <rect x="3" y="6" width="10" height="8" rx="1.5" stroke="currentColor" stroke-width="1.3"/>
                <path d="M5.5 6V4.5a2.5 2.5 0 015 0V6" stroke="currentColor" stroke-width="1.3"/>
              </svg>
            </span>
            Model Vault
          </button>
          <button class="nav-tab" role="tab" id="tab-reports" aria-controls="panel-reports" aria-selected="false">
            <span class="nav-glyph" aria-hidden="true">
              <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
                <path d="M3.5 2.5h6l3.5 3.5v7.5a1 1 0 01-1 1h-8.5a1 1 0 01-1-1v-10a1 1 0 011-1z" stroke="currentColor" stroke-width="1.3"/>
                <path d="M9.5 2.5v3.5h3.5M6 8.5h4M6 11h4" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>
              </svg>
            </span>
            Reports &amp; Export
          </button>
        </div>
      </div>

      <!-- ── Region C: Footer Local Prototype Card ────────────────── -->
      <div class="sidebar-footer" aria-label="System information">
        <strong>Local Prototype</strong>
        PromptGuard AI runs entirely on this device. No text is sent to external services. The rule-based detector
        checks a small set of known patterns.
      </div>
    </nav>"""

assert old_html_sidebar in html, "Could not find old_html_sidebar in html!"
html = html.replace(old_html_sidebar, new_html_sidebar, 1)
print("Replaced HTML sidebar structure successfully!")

# ── 3. HTML REPLACEMENT: Topbar Theme Toggle Button ────────────────────────
old_theme_btn = """          <button class="theme-toggle-btn" id="theme-toggle-btn" type="button" aria-label="Toggle Light/Dark Theme" title="Switch Theme">
            <span id="theme-icon" aria-hidden="true">&#127769;</span>
            <span id="theme-text">Dark</span>
          </button>"""

new_theme_btn = """          <button class="theme-toggle-btn" id="theme-toggle-btn" type="button" aria-label="Switch to Light mode" title="Switch to Light mode">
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
          </button>"""

assert old_theme_btn in html, "Could not find old_theme_btn in html!"
html = html.replace(old_theme_btn, new_theme_btn, 1)
print("Replaced Topbar theme toggle button successfully!")

# ── 4. JS REPLACEMENT: Two-State Theme Engine ──────────────────────────────
old_theme_js = """    /* ── GAP-04: Theme Toggle Engine ─────────────────────────────────────── */
    function initTheme() {
      const savedTheme = localStorage.getItem("promptguard_theme") || (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
      applyTheme(savedTheme);

      const toggleBtn = document.getElementById("theme-toggle-btn");
      if (toggleBtn) {
        toggleBtn.addEventListener("click", function () {
          const current = document.documentElement.getAttribute("data-theme") || "dark";
          const next = current === "light" ? "dark" : "light";
          applyTheme(next);
        });
      }

      const select = document.getElementById("settings-theme-select");
      if (select) {
        select.value = savedTheme;
        select.addEventListener("change", function () {
          applyTheme(this.value);
        });
      }
    }

    function applyTheme(theme) {
      document.documentElement.setAttribute("data-theme", theme);
      localStorage.setItem("promptguard_theme", theme);
      const icon = document.getElementById("theme-icon");
      const text = document.getElementById("theme-text");
      if (icon) icon.textContent = theme === "light" ? "\\u2600\\ufe0f" : "\\ud83c\\udf19";
      if (text) text.textContent = theme === "light" ? "Light" : "Dark";

      const select = document.getElementById("settings-theme-select");
      if (select && select.value !== theme) {
        select.value = theme;
      }
    }"""

new_theme_js = """    /* ── Two-State Dark/Light Theme Engine ───────────────────────────────── */
    function initTheme() {
      const savedTheme = localStorage.getItem("promptguard_theme") || "dark";
      applyTheme(savedTheme === "light" ? "light" : "dark");

      const toggleBtn = document.getElementById("theme-toggle-btn");
      if (toggleBtn) {
        toggleBtn.addEventListener("click", function () {
          const current = document.documentElement.getAttribute("data-theme") || "dark";
          const next = current === "light" ? "dark" : "light";
          applyTheme(next);
        });
      }

      const select = document.getElementById("settings-theme-select");
      if (select) {
        select.value = savedTheme === "light" ? "light" : "dark";
        select.addEventListener("change", function () {
          applyTheme(this.value === "light" ? "light" : "dark");
        });
      }
    }

    function applyTheme(theme) {
      const isLight = theme === "light";
      const normalized = isLight ? "light" : "dark";
      document.documentElement.setAttribute("data-theme", normalized);
      localStorage.setItem("promptguard_theme", normalized);

      const toggleBtn = document.getElementById("theme-toggle-btn");
      const iconWrap = document.getElementById("theme-icon");
      const textSpan = document.getElementById("theme-text");

      if (toggleBtn) {
        toggleBtn.setAttribute("aria-label", isLight ? "Switch to Dark mode" : "Switch to Light mode");
        toggleBtn.setAttribute("title", isLight ? "Switch to Dark mode" : "Switch to Light mode");
      }

      if (iconWrap) {
        while (iconWrap.firstChild) {
          iconWrap.removeChild(iconWrap.firstChild);
        }
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("width", "14");
        svg.setAttribute("height", "14");
        svg.setAttribute("viewBox", "0 0 24 24");
        svg.setAttribute("fill", "none");
        svg.setAttribute("stroke", "currentColor");
        svg.setAttribute("stroke-width", "2");
        svg.setAttribute("stroke-linecap", "round");
        svg.setAttribute("stroke-linejoin", "round");

        if (isLight) {
          // In Light mode, show Moon icon and label "Dark Mode"
          const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
          path.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z");
          svg.appendChild(path);
        } else {
          // In Dark mode, show Sun icon and label "Light Mode"
          const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
          circle.setAttribute("cx", "12");
          circle.setAttribute("cy", "12");
          circle.setAttribute("r", "5");
          svg.appendChild(circle);
          const linesData = [
            [12, 1, 12, 3], [12, 21, 12, 23],
            [4.22, 4.22, 5.64, 5.64], [18.36, 18.36, 19.78, 19.78],
            [1, 12, 3, 12], [21, 12, 23, 12],
            [4.22, 19.78, 5.64, 18.36], [18.36, 5.64, 19.78, 4.22]
          ];
          linesData.forEach(function (coords) {
            const line = document.createElementNS("http://www.w3.org/2000/svg", "line");
            line.setAttribute("x1", coords[0]);
            line.setAttribute("y1", coords[1]);
            line.setAttribute("x2", coords[2]);
            line.setAttribute("y2", coords[3]);
            svg.appendChild(line);
          });
        }
        iconWrap.appendChild(svg);
      }

      if (textSpan) {
        textSpan.textContent = isLight ? "Dark Mode" : "Light Mode";
      }

      const select = document.getElementById("settings-theme-select");
      if (select && select.value !== normalized) {
        select.value = normalized;
      }
    }"""

assert old_theme_js in html, "Could not find old_theme_js in html!"
html = html.replace(old_theme_js, new_theme_js, 1)
print("Replaced Theme JS successfully!")

# ── 5. CSS REPLACEMENT: Media Queries & Responsive Breakpoints ─────────────
old_mq = """    @media (max-width: 980px) {
      .shell {
        grid-template-columns: 190px minmax(0, 1fr);
        width: min(100% - 1.5rem, 900px);
        gap: .85rem;
      }

      .sidebar {
        padding-inline: .65rem;
      }

      .overview-grid {
        grid-template-columns: 1fr;
      }

      .summary-card {
        min-height: 170px;
      }

      .workspace-grid {
        grid-template-columns: minmax(0, 1fr);
      }

      .quick-links {
        grid-template-columns: 1fr;
      }
    }

    @media (max-width: 700px) {
      .shell {
        display: block;
        width: min(100% - 1.25rem, 620px);
        padding-top: .65rem;
      }

      .sidebar {
        position: static;
        height: auto;
        min-height: 0;
        margin-bottom: .75rem;
        padding: .7rem;
      }

      .sidebar .brand {
        padding: .1rem .2rem .65rem;
      }

      .nav-label,
      .sidebar-footer {
        display: none;
      }

      .primary-nav {
        display: flex;
        gap: var(--space-xs);
        overflow-x: auto;
        padding-bottom: .1rem;
      }

      .nav-tab {
        flex: 1 0 auto;
        justify-content: center;
        min-height: 2.55rem;
        padding: .55rem .6rem;
      }

      .nav-glyph {
        display: none;
      }

      .topbar {
        min-height: 3.4rem;
        padding: .35rem 0 .75rem;
      }

      .topbar-title {
        font-size: .82rem;
      }

      .topbar-right {
        gap: .5rem;
      }

      .prototype-tag {
        font-size: .59rem;
      }"""

new_mq = """    @media (max-width: 1080px) {
      .overview-grid {
        grid-template-columns: 1fr;
      }
      .overview-lower {
        grid-template-columns: 1fr;
      }
      .workspace-grid {
        grid-template-columns: 1fr;
      }
      .quick-links {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    @media (max-width: 980px) {
      .shell {
        grid-template-columns: 210px minmax(0, 1fr);
        width: min(100% - 1.5rem, 960px);
        gap: 1rem;
      }

      .sidebar {
        padding-inline: .65rem;
      }

      .summary-card {
        min-height: 170px;
      }
    }

    @media (max-width: 768px) {
      .shell {
        display: flex;
        flex-direction: column;
        width: min(100% - 1rem, 640px);
        padding-top: .65rem;
      }

      .sidebar {
        position: static;
        height: auto;
        max-height: none;
        min-height: 0;
        margin-bottom: 1rem;
        padding: .85rem;
      }

      .sidebar .brand {
        padding: .1rem .2rem .65rem;
      }

      .sidebar-nav-wrap {
        max-height: 320px;
        overflow-y: auto;
      }

      .primary-nav {
        display: flex;
        flex-direction: column;
        gap: 0.2rem;
      }

      .nav-tab {
        min-height: 2.35rem;
        padding: .45rem .6rem;
        font-size: 0.78rem;
      }

      .sidebar-footer {
        display: block;
        margin-top: 0.75rem;
      }

      .quick-links {
        grid-template-columns: 1fr;
      }

      .topbar {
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
      }"""

assert old_mq in html, "Could not find old_mq in html!"
html = html.replace(old_mq, new_mq, 1)
print("Replaced Media Queries successfully!")

# ── 6. CSS ENHANCEMENT: Light Theme and Component Tokens ───────────────────
old_light_theme = """    /* ── GAP-04: Enterprise Light Theme & Tokens ───────────────────────── */
    [data-theme="light"] {
      color-scheme: light;
      --bg: #f1f5f9;
      --bg-elevated: #ffffff;
      --surface: #ffffff;
      --surface-input: #f8fafc;
      --surface-card: linear-gradient(145deg, #ffffff, #f8fafc 72%);
      --surface-hover: #f1f5f9;

      /* Text */
      --text-primary: #0f172a;
      --text-secondary: #334155;
      --text-muted: #64748b;
      --text-dim: #94a3b8;

      /* Accents */
      --cyan: #0284c7;
      --cyan-soft: #0369a1;
      --cyan-text: #0369a1;
      --cyan-bg: #e0f2fe;
      --cyan-border: #bae6fd;
      --teal: #0d9488;
      --blue-primary: #2563eb;
      --blue-hover: #1d4ed8;
      --blue-shadow: rgba(37, 99, 235, 0.18);

      /* Status */
      --amber: #b45309;
      --amber-text: #92400e;
      --amber-bg: #fef3c7;
      --amber-border: #fde68a;
      --red-text: #b91c1c;
      --red-bg: #fee2e2;
      --red-border: #fecaca;
      --green: #059669;
      --green-text: #065f46;

      /* Borders */
      --border-subtle: #e2e8f0;
      --border-card: #cbd5e1;
      --border-input: #cbd5e1;
      --border-active: #3b82f6;

      /* Shadows */
      --shadow-card: 0 4px 16px rgba(0, 0, 0, 0.06), 0 1px 2px rgba(0, 0, 0, 0.04);
      --shadow-elevated: 0 10px 25px rgba(0, 0, 0, 0.08), 0 1px 3px rgba(0, 0, 0, 0.05);

      /* Focus */
      --focus: #2563eb;
      --focus-ring: 0 0 0 3px rgba(37, 99, 235, 0.25);
    }"""

new_light_theme = """    /* ── Professional Enterprise Light Theme & Tokens ───────────────────── */
    [data-theme="light"] {
      color-scheme: light;
      --bg: #f8fafc;
      --bg-elevated: #ffffff;
      --surface: #ffffff;
      --surface-input: #f1f5f9;
      --surface-card: #ffffff;
      --surface-hover: #f1f5f9;

      /* Text - Refined Navy Typography & Slate Grays */
      --text-primary: #0f172a;
      --text-secondary: #334155;
      --text-muted: #64748b;
      --text-dim: #94a3b8;

      /* Accents - Accessible Cyan & Teal */
      --cyan: #0284c7;
      --cyan-soft: #0369a1;
      --cyan-text: #0369a1;
      --cyan-bg: #e0f2fe;
      --cyan-border: #bae6fd;
      --teal: #0d9488;
      --blue-primary: #2563eb;
      --blue-hover: #1d4ed8;
      --blue-shadow: rgba(37, 99, 235, 0.15);

      /* Status Badges & Alerts */
      --amber: #b45309;
      --amber-text: #92400e;
      --amber-bg: #fef3c7;
      --amber-border: #fde68a;
      --red-text: #b91c1c;
      --red-bg: #fee2e2;
      --red-border: #fecaca;
      --green: #059669;
      --green-text: #065f46;

      /* Clean Refined Borders */
      --border-subtle: #e2e8f0;
      --border-card: #cbd5e1;
      --border-input: #cbd5e1;
      --border-active: #0284c7;

      /* Professional Elevated Shadows */
      --shadow-card: 0 4px 16px rgba(0, 0, 0, 0.05), 0 1px 2px rgba(0, 0, 0, 0.03);
      --shadow-elevated: 0 10px 25px rgba(0, 0, 0, 0.07), 0 1px 3px rgba(0, 0, 0, 0.04);

      /* Focus Ring */
      --focus: #0284c7;
      --focus-ring: 0 0 0 3px rgba(2, 132, 199, 0.25);
    }

    [data-theme="light"] body {
      background:
        radial-gradient(ellipse at 78% -18%, rgba(2, 132, 199, 0.07) 0, transparent 38rem),
        radial-gradient(ellipse at 8% 42%, rgba(13, 148, 136, 0.05) 0, transparent 30rem),
        #f8fafc;
    }

    [data-theme="light"] .sidebar {
      background: #ffffff;
      border-color: #cbd5e1;
      box-shadow: 0 4px 24px rgba(0, 0, 0, 0.06);
    }

    [data-theme="light"] .brand-name {
      color: #0f172a;
    }
    [data-theme="light"] .brand-caption {
      color: #64748b;
    }

    [data-theme="light"] .nav-group-label {
      color: #64748b;
    }

    [data-theme="light"] .nav-tab {
      color: #334155;
    }
    [data-theme="light"] .nav-tab:hover {
      background: #f1f5f9;
      border-color: #cbd5e1;
      color: #0f172a;
    }
    [data-theme="light"] .nav-tab[aria-selected="true"] {
      background: #e0f2fe;
      color: #0369a1;
      border-color: #38bdf8;
      box-shadow: inset 3px 0 #0284c7;
    }

    [data-theme="light"] .sidebar-footer {
      background: #f8fafc;
      border-color: #e2e8f0;
      color: #64748b;
    }
    [data-theme="light"] .sidebar-footer strong {
      color: #0f172a;
    }

    [data-theme="light"] .topbar {
      border-bottom-color: #e2e8f0;
    }
    [data-theme="light"] .topbar-title {
      color: #0f172a;
    }
    [data-theme="light"] .prototype-tag {
      background: #f1f5f9;
      border-color: #cbd5e1;
      color: #475569;
    }

    [data-theme="light"] .card {
      background: #ffffff;
      border-color: #cbd5e1;
      box-shadow: 0 2px 10px rgba(0, 0, 0, 0.04);
    }
    [data-theme="light"] .card-heading {
      color: #0f172a;
    }
    [data-theme="light"] .card-copy {
      color: #475569;
    }
    [data-theme="light"] .section-kicker {
      color: #0284c7;
    }

    [data-theme="light"] .security-posture-card {
      background: #ffffff;
      border-color: #cbd5e1;
      box-shadow: 0 4px 18px rgba(0, 0, 0, 0.05);
    }
    [data-theme="light"] .posture-item {
      background: #f8fafc;
      border-color: #e2e8f0;
    }
    [data-theme="light"] .posture-label {
      color: #334155;
    }
    [data-theme="light"] .posture-val {
      color: #0f172a;
    }
    [data-theme="light"] .posture-distinction-banner {
      background: #f0fdf4;
      border-color: #bbf7d0;
      color: #166534;
    }
    [data-theme="light"] .posture-distinction-banner strong {
      color: #14532d;
    }
    [data-theme="light"] .posture-distinction-text {
      color: #166534;
    }

    [data-theme="light"] .quick-link {
      background: #f8fafc;
      border-color: #cbd5e1;
      color: #0f172a;
    }
    [data-theme="light"] .quick-link:hover {
      background: #f1f5f9;
      border-color: #0284c7;
    }
    [data-theme="light"] .quick-link-title {
      color: #0f172a;
    }
    [data-theme="light"] .quick-link-desc {
      color: #64748b;
    }

    [data-theme="light"] .threat-gauge-card,
    [data-theme="light"] .activity-chart-card {
      background: #ffffff;
      border-color: #cbd5e1;
    }

    [data-theme="light"] #safety-gauge-svg-score,
    [data-theme="light"] #gauge-score-text,
    [data-theme="light"] #gauge-status-text {
      fill: #0f172a !important;
    }

    [data-theme="light"] #safety-gauge-svg-unit,
    [data-theme="light"] #gauge-unit-text {
      fill: #64748b !important;
    }

    [data-theme="light"] #safety-gauge-pivot-outer,
    [data-theme="light"] #gauge-pivot-outer {
      fill: #ffffff !important;
    }

    [data-theme="light"] #safety-gauge-svg text,
    [data-theme="light"] #threat-gauge-svg text,
    [data-theme="light"] .activity-svg text,
    [data-theme="light"] #defense-activity-svg text {
      fill: #475569 !important;
    }

    [data-theme="light"] .activity-svg line,
    [data-theme="light"] #defense-activity-svg line,
    [data-theme="light"] .chart-gridline {
      stroke: #e2e8f0 !important;
    }

    [data-theme="light"] .metric-card {
      background: #f8fafc;
      border-color: #cbd5e1;
    }
    [data-theme="light"] .metric-num {
      color: #0f172a;
    }
    [data-theme="light"] .metric-label {
      color: #64748b;
    }

    [data-theme="light"] .quiet-state {
      background: #f8fafc;
      border-color: #e2e8f0;
      color: #64748b;
    }
    [data-theme="light"] .quiet-state strong {
      color: #0f172a;
    }

    [data-theme="light"] code {
      background: #f1f5f9;
      color: #0f172a;
      border: 1px solid #e2e8f0;
    }
    [data-theme="light"] pre {
      background: #f8fafc;
      color: #0f172a;
      border: 1px solid #cbd5e1;
    }

    [data-theme="light"] .theme-toggle-btn {
      background: #ffffff;
      border-color: #cbd5e1;
      color: #0f172a;
    }
    [data-theme="light"] .theme-toggle-btn:hover {
      background: #f8fafc;
      border-color: #0284c7;
    }"""

assert old_light_theme in html, "Could not find old_light_theme in html!"
html = html.replace(old_light_theme, new_light_theme, 1)
print("Replaced Light Theme CSS successfully!")

with open('backend/templates/index.html', 'w', encoding='utf-8') as f:
    f.write(html)

print("Saved updated index.html successfully!")

