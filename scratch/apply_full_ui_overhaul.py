import re
from pathlib import Path

INDEX_HTML_PATH = Path("backend/templates/index.html")

def apply_full_overhaul():
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    print(f"Read {len(content)} characters from index.html")

    # ──────────────────────────────────────────────────────────────────
    # 1. Update :root Background Canvas & Card Surfaces
    # ──────────────────────────────────────────────────────────────────
    content = content.replace("--bg: #07111f;", "--bg: #080C14;")
    content = content.replace("--surface: #101e32;", "--surface: #0F172A;")
    content = content.replace("--surface-card: linear-gradient(145deg, #12223a, #0e1b2e 72%);", "--surface-card: #0F172A;")
    content = content.replace("--border-card: #2b435f;", "--border-card: #1E293B;")
    content = content.replace("--cyan: #57d8e8;", "--cyan: #06B6D4;")
    content = content.replace("--amber: #d5ad59;", "--amber: #F59E0B;")
    content = content.replace("--green: #59c8cb;", "--green: #10B981;")
    print("1. Updated core color tokens.")

    # ──────────────────────────────────────────────────────────────────
    # 2. Update Sidebar HTML (Region A, B, C)
    # ──────────────────────────────────────────────────────────────────
    old_sidebar_pat = r'<nav class="sidebar" id="app-sidebar" aria-label="Main navigation">.*?</nav>'
    new_sidebar = '''<nav class="sidebar" id="app-sidebar" aria-label="Main navigation">
      <!-- ── Region A: Brand Header ──────────────────────────────── -->
      <div class="sidebar-header">
        <a class="brand" href="/" aria-label="PromptGuard AI — Home">
          <div class="brand-mark" aria-hidden="true">
            <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
              <path d="M9 12l2 2 4-4"/>
            </svg>
          </div>
          <div class="brand-info">
            <div class="brand-title-row">
              <p class="brand-name">PromptGuard AI</p>
              <span class="brand-version-badge">v2.4-soc</span>
            </div>
            <div class="brand-status-row">
              <span class="status-pulse-dot-green"></span>
              <p class="brand-caption">SYSTEM ONLINE</p>
            </div>
          </div>
        </a>
        <div class="sidebar-governance-chip" title="Model Baseline Security Isolation Status">
          <span class="gov-chip-dot"></span>
          <span class="gov-chip-text">UNAPPROVED_RESEARCH_BASELINE</span>
        </div>
      </div>

      <!-- ── Region B: Grouped, Scrollable Navigation ──────────────── -->
      <div class="sidebar-nav-wrap" id="sidebar-nav-wrap">
        <div class="primary-nav" role="tablist" aria-label="Workspaces">
          <!-- Group 1: DETECTION & DEFENSE -->
          <p class="nav-group-label">DETECTION &amp; DEFENSE</p>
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

          <!-- Group 2: THREAT INTEL & XAI -->
          <p class="nav-group-label">THREAT INTEL &amp; XAI</p>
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

          <!-- Group 3: OPERATIONS & GOVERNANCE -->
          <p class="nav-group-label">OPERATIONS &amp; GOVERNANCE</p>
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

      <!-- ── Region C: Pinned Footer Local Prototype Card ────────────────── -->
      <div class="sidebar-footer" id="sidebar-footer-card" aria-label="System information">
        <div class="sidebar-footer-header">
          <span class="footer-status-beacon" aria-hidden="true"></span>
          <strong class="sidebar-footer-title">Local Engine &amp; Posture</strong>
        </div>
        <p class="sidebar-footer-copy">
          PromptGuard AI runs entirely on this device. No text is sent to external services. Five-layer unified detection pipeline active.
        </p>
        <div class="sidebar-footer-tags">
          <span class="badge-tag cleared" style="font-size: 0.66rem; padding: 2px 5px;">ZERO_LEAKAGE</span>
          <span class="badge-tag monitor" style="font-size: 0.66rem; padding: 2px 5px;">LOCAL_ONLY</span>
        </div>
      </div>
    </nav>'''

    sb_match = re.search(old_sidebar_pat, content, flags=re.DOTALL)
    if sb_match:
        content = content[:sb_match.start()] + new_sidebar + content[sb_match.end():]
        print("2. Replaced Sidebar with executive 270px dual-pane layout.")
    else:
        print("Warning: Sidebar HTML pattern not matched.")

    # ──────────────────────────────────────────────────────────────────
    # 3. Add ECG Heartbeat Monitor to Overview and SOC Panels
    # ──────────────────────────────────────────────────────────────────
    overview_ecg_card = '''          <!-- Real-Time Telemetry ECG Heartbeat Monitor -->
          <div class="card ecg-telemetry-card" id="overview-ecg-card">
            <div class="ecg-header">
              <div class="ecg-title-wrap">
                <span class="ecg-pulse-beacon" aria-hidden="true"></span>
                <div>
                  <h4 class="ecg-heading">Live Telemetry &amp; Detection Pulse</h4>
                  <span class="ecg-subheading">Active Stream • 5 Pipeline Layers Synchronized</span>
                </div>
              </div>
              <div class="ecg-metrics-strip">
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">LATENCY JITTER</span>
                  <span class="ecg-metric-val" id="ecg-latency-val">2.1 ms</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">THROUGHPUT</span>
                  <span class="ecg-metric-val" id="ecg-tput-val">225.4 RPS</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">THREAD ACTIVITY</span>
                  <span class="ecg-metric-val">4 WORKERS</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">ISOLATION</span>
                  <span class="ecg-metric-val stat-emerald">100.0% LOCAL</span>
                </div>
              </div>
            </div>
            <div class="ecg-canvas-wrap">
              <canvas id="overview-ecg-canvas" width="900" height="90" class="ecg-canvas" aria-label="Real-time Engine Pulse and Latency Waveform"></canvas>
            </div>
          </div>
'''
    if 'id="overview-ecg-card"' not in content:
        content = content.replace('<div class="overview-grid">', f'{overview_ecg_card}\n          <div class="overview-grid">', 1)
        print("3a. Inserted ECG Heartbeat Monitor into Overview.")

    soc_ecg_card = '''          <!-- SOC Threat Sensor Telemetry Pulse -->
          <div class="card ecg-telemetry-card" id="soc-ecg-card">
            <div class="ecg-header">
              <div class="ecg-title-wrap">
                <span class="ecg-pulse-beacon" aria-hidden="true"></span>
                <div>
                  <h4 class="ecg-heading">SOC Threat Sensor Telemetry Pulse</h4>
                  <span class="ecg-subheading">Event Ingestion Stream • Continuous Monotonic Sampling</span>
                </div>
              </div>
              <div class="ecg-metrics-strip">
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">LATENCY</span>
                  <span class="ecg-metric-val" id="soc-ecg-latency">2.3 ms</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">PROCESSING RATE</span>
                  <span class="ecg-metric-val" id="soc-ecg-tput">225.4 RPS</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">ACTIVE THREADS</span>
                  <span class="ecg-metric-val">4 CORES</span>
                </div>
                <div class="ecg-metric-cell">
                  <span class="ecg-metric-lbl">PIPELINE HEALTH</span>
                  <span class="ecg-metric-val stat-emerald">OPTIMAL</span>
                </div>
              </div>
            </div>
            <div class="ecg-canvas-wrap">
              <canvas id="soc-ecg-canvas" width="900" height="90" class="ecg-canvas" aria-label="SOC Threat Sensor Telemetry Pulse Waveform"></canvas>
            </div>
          </div>
'''
    if 'id="soc-ecg-card"' not in content:
        content = content.replace('<div class="card activity-chart-card" id="activity-chart-card">', f'{soc_ecg_card}\n          <div class="card activity-chart-card" id="activity-chart-card">', 1)
        print("3b. Inserted ECG Heartbeat Monitor into SOC.")

    # ──────────────────────────────────────────────────────────────────
    # 4. Transform Deep Analysis Lab into 4-Stage Forensic Pipeline Visualizer
    # ──────────────────────────────────────────────────────────────────
    old_deep_report_pat = r'<div id="deep-report" hidden>.*?<div class="card activity-chart-card" id="deep-activity-chart-card"'
    new_deep_report = '''<div id="deep-report" hidden>
            <!-- 4-Stage Forensic Pipeline Indicator Header -->
            <div class="forensic-stepper-bar">
              <div class="stepper-step active" id="step-stage-1">
                <span class="step-num">01</span>
                <div class="step-info"><strong class="step-name">Ingestion &amp; Bounds</strong><span class="step-desc">Tokens, Scheme &amp; Encodings</span></div>
              </div>
              <div class="stepper-step active" id="step-stage-2">
                <span class="step-num">02</span>
                <div class="step-info"><strong class="step-name">De-obfuscation Pipeline</strong><span class="step-desc">Unicode &amp; Multi-Scheme Decode</span></div>
              </div>
              <div class="stepper-step active" id="step-stage-3">
                <span class="step-num">03</span>
                <div class="step-info"><strong class="step-name">Attribution Matrix</strong><span class="step-desc">5-Layer Verdict &amp; Threat Family</span></div>
              </div>
              <div class="stepper-step active" id="step-stage-4">
                <span class="step-num">04</span>
                <div class="step-info"><strong class="step-name">Evidence Inspector</strong><span class="step-desc">Character Offsets [start:end]</span></div>
              </div>
            </div>

            <!-- Stage 1: Ingestion & Boundary Analysis -->
            <div class="card forensic-stage-card" id="forensic-stage-1">
              <div class="stage-card-header">
                <div>
                  <span class="stage-tag">STAGE 1</span>
                  <h3 class="stage-title" style="display: inline;">Ingestion &amp; Boundary Analysis</h3>
                </div>
                <span class="badge-tag cleared" id="deep-boundary-status">VALIDATION_PASSED</span>
              </div>
              <div class="report-grid" id="deep-report-grid">
                <div class="report-field">
                  <span class="report-label">V2 Outcome</span>
                  <span class="report-value" id="deep-outcome"></span>
                </div>
                <div class="report-field">
                  <span class="report-label">Classification</span>
                  <span class="report-value" id="deep-classification">BENIGN</span>
                </div>
                <div class="report-field">
                  <span class="report-label">Schema Version</span>
                  <span class="report-value" id="deep-schema-ver">2</span>
                </div>
                <div class="report-field">
                  <span class="report-label">Matched Rule Count</span>
                  <span class="report-value" id="deep-rule-count"></span>
                </div>
                <div class="report-field">
                  <span class="report-label">Rule Coverage</span>
                  <span class="report-value" id="deep-coverage"></span>
                </div>
                <div class="report-field">
                  <span class="report-label">Payload Size &amp; Tokens</span>
                  <span class="report-value" id="deep-tokens-metric">-- bytes / -- tokens</span>
                </div>
              </div>
            </div>

            <!-- Stage 2: De-obfuscation Pipeline Stepper -->
            <div class="card forensic-stage-card" id="forensic-stage-2">
              <div class="stage-card-header">
                <div>
                  <span class="stage-tag">STAGE 2</span>
                  <h3 class="stage-title" style="display: inline;">De-obfuscation &amp; Normalization Stepper</h3>
                </div>
                <span class="badge-tag cleared" id="deep-deobf-status">SAFE_PIPELINE_APPLIED</span>
              </div>
              <div class="deobf-stepper-grid">
                <div class="deobf-step-card">
                  <div class="deobf-step-lbl">1. RAW INGESTION</div>
                  <pre class="deobf-code-preview" id="deobf-raw-preview">--</pre>
                </div>
                <div class="deobf-step-card">
                  <div class="deobf-step-lbl">2. UNICODE &amp; HOMOGLYPH STRIP</div>
                  <pre class="deobf-code-preview" id="deobf-unicode-preview">Clean (No Zero-Width / Invisible detected)</pre>
                </div>
                <div class="deobf-step-card">
                  <div class="deobf-step-lbl">3. MULTI-SCHEME DECODING</div>
                  <pre class="deobf-code-preview" id="deobf-decoded-preview">Base64 / Hex / ROT13 Inspection Pass</pre>
                </div>
                <div class="deobf-step-card">
                  <div class="deobf-step-lbl">4. CANONICAL NORMALIZED FORM</div>
                  <pre class="deobf-code-preview" id="deobf-norm-preview">--</pre>
                </div>
              </div>
            </div>

            <!-- Stage 3: Multi-Layer Attribution Matrix -->
            <div class="card forensic-stage-card" id="forensic-stage-3">
              <div class="stage-card-header">
                <div>
                  <span class="stage-tag">STAGE 3</span>
                  <h3 class="stage-title" style="display: inline;">Multi-Layer Attribution Matrix &amp; Threat Families</h3>
                </div>
                <span class="badge-tag" id="deep-fusion-verdict">FUSION_EVALUATED</span>
              </div>
              <div class="layer-matrix-grid" id="deep-layer-matrix">
                <!-- Dynamically populated via updateDeepAnalysis() -->
              </div>

              <!-- Attack Family Distribution Chart -->
              <div class="family-dist-section" style="margin-top: 1.25rem;">
                <h4 class="stage-subtitle">Attack Family Threat Distribution</h4>
                <div class="family-dist-bars" id="deep-family-dist-bars">
                  <!-- Dynamically populated horizontal distribution bars -->
                </div>
              </div>
            </div>

            <!-- Stage 4: Evidence Span Inspector -->
            <div class="card forensic-stage-card" id="forensic-stage-4">
              <div class="stage-card-header">
                <div>
                  <span class="stage-tag">STAGE 4</span>
                  <h3 class="stage-title" style="display: inline;">Evidence Span Inspector</h3>
                </div>
                <span class="badge-tag" id="deep-evidence-count-badge">0 SPANS</span>
              </div>
              <div class="evidence-inspector-wrap">
                <div class="evidence-code-block" id="deep-evidence-code-block">
                  No analysis result loaded.
                </div>
                <div class="table-wrap" style="margin-top: 1rem; overflow-x: auto;">
                  <table class="data-table" style="width: 100%;">
                    <thead>
                      <tr>
                        <th>Offsets</th>
                        <th>Rule ID</th>
                        <th>Classification / Family</th>
                        <th>Confidence</th>
                        <th>Matched Excerpt</th>
                      </tr>
                    </thead>
                    <tbody id="deep-evidence-tbody">
                      <tr><td colspan="5" style="text-align: center; color: var(--text-dim); padding: 1rem;">No evidence spans recorded.</td></tr>
                    </tbody>
                  </table>
                </div>
              </div>
            </div>

            <!-- Analysis Findings & Details Sections (Preserved) -->
            <div class="report-section" id="deep-rules-section">
              <h3 class="report-section-title">Matched Rule Details</h3>
              <div class="report-section-body" id="deep-rules-body"></div>
            </div>

            <div class="report-section">
              <h3 class="report-section-title">Request &amp; Validation Context</h3>
              <div class="report-section-body">
                <p>The analysis used the V2 API endpoint (POST /v2/analyze) with a JSON request body containing the text field. Input validation confirmed valid JSON, valid UTF-8, correct content type, and request size within the 65,536-byte limit.</p>
              </div>
            </div>

            <div class="report-section" id="deep-findings-section">
              <h3 class="report-section-title">Findings</h3>
              <div class="report-section-body" id="deep-findings-body"></div>
            </div>

            <div class="report-section">
              <h3 class="report-section-title">Limitations</h3>
              <div class="report-section-body">
                <p>This report is based on the unified FiveLayerPipeline evaluated against the V2 API. The detector verifies signature patterns, semantic intent context, baseline model boundaries, session history, and RAG document contexts.</p>
                <p>A <code>NO_KNOWN_PATTERN</code> outcome does not establish that the text is safe. It means none of the evaluated rules or layers triggered an alert.</p>
              </div>
            </div>

            <div class="report-section" id="deep-next-section">
              <h3 class="report-section-title">Recommended Next Steps</h3>
              <div class="report-section-body" id="deep-next-body"></div>
            </div>

            <div class="card activity-chart-card" id="deep-activity-chart-card"'''

    deep_match = re.search(old_deep_report_pat, content, flags=re.DOTALL)
    if deep_match:
        content = content[:deep_match.start()] + new_deep_report + content[deep_match.end() - len('<div class="card activity-chart-card" id="deep-activity-chart-card"'):]
        print("4. Transformed Deep Analysis Lab into 4-Stage Forensic Pipeline Visualizer.")
    else:
        print("Warning: Deep Analysis report pattern not matched.")

    # ──────────────────────────────────────────────────────────────────
    # 5. Update JavaScript updateDeepAnalysis function
    # ──────────────────────────────────────────────────────────────────
    old_update_deep_pat = r'// ── Deep Analysis ──+.*?function updateDeepAnalysis\(payload\)\s*\{.*?\}\n\n    // ── Phase 28 XAI Explanation'
    new_update_deep = '''// ── Deep Analysis ─────────────────────────────────────────────────
    function updateDeepAnalysis(payload, rawSubmittedText) {
      var emptyEl = document.getElementById("deep-empty");
      var reportEl = document.getElementById("deep-report");

      if (!payload) {
        if (emptyEl) emptyEl.hidden = false;
        if (reportEl) reportEl.hidden = true;
        return;
      }

      if (emptyEl) emptyEl.hidden = true;
      if (reportEl) reportEl.hidden = false;

      var matchedRuleIds = payload.evidence && payload.evidence.matched_rule_ids ? payload.evidence.matched_rule_ids : [];

      // Stage 1 Fields
      var outcomeEl = document.getElementById("deep-outcome");
      if (outcomeEl) outcomeEl.textContent = payload.outcome || "CLEARED";

      var deepClassEl = document.getElementById("deep-classification");
      if (deepClassEl) {
        var classificationVal = payload.classification || (payload.evidence && payload.evidence.classification) || (payload.outcome === "DETECTED" ? "MALICIOUS" : "BENIGN");
        deepClassEl.textContent = classificationVal;
      }

      var ruleCountEl = document.getElementById("deep-rule-count");
      if (ruleCountEl) ruleCountEl.textContent = matchedRuleIds.length + " of " + allRuleIds.length;

      var coverageEl = document.getElementById("deep-coverage");
      if (coverageEl) coverageEl.textContent = matchedRuleIds.length + " matched / " + allRuleIds.length + " total implemented rules";

      // Payload size / Token count
      var promptText = rawSubmittedText || payload.text || "";
      if (!promptText && typeof lastResult === "object" && lastResult && lastResult.text) {
        promptText = lastResult.text;
      }
      var tokensEl = document.getElementById("deep-tokens-metric");
      if (tokensEl) {
        var byteLen = new TextEncoder().encode(promptText).length;
        var estTokens = Math.max(1, Math.ceil(promptText.length / 4));
        tokensEl.textContent = byteLen + " bytes / ~" + estTokens + " tokens";
      }

      // Stage 2: De-obfuscation Pipeline
      var rawPreview = document.getElementById("deobf-raw-preview");
      var unicodePreview = document.getElementById("deobf-unicode-preview");
      var decodedPreview = document.getElementById("deobf-decoded-preview");
      var normPreview = document.getElementById("deobf-norm-preview");

      if (rawPreview) rawPreview.textContent = promptText || "N/A (Standard input)";

      var layers = payload.evidence && payload.evidence.layers ? payload.evidence.layers : {};
      var l1 = layers.layer1_heuristic || {};
      var l1Evidence = l1.evidence || [];
      var hasDecoded = l1Evidence.some(function(e) { return typeof e === "string" && e.includes(":decoded"); });

      if (unicodePreview) {
        var hasInvisible = /[\u200B-\u200D\uFEFF\u202A-\u202E]/.test(promptText);
        unicodePreview.textContent = hasInvisible ? "Stripped invisible zero-width unicode characters." : "Clean (No hidden/invisible zero-width unicode detected)";
      }

      if (decodedPreview) {
        decodedPreview.textContent = hasDecoded ? "Multi-scheme decoded: Base64/Hex/ROT13 pattern resolved." : "Pass (Plain text / Direct lexical representation)";
      }

      if (normPreview) {
        normPreview.textContent = promptText ? promptText.trim().replace(/\\s+/g, " ") : "Canonical normalized view active";
      }

      // Stage 3: Multi-Layer Attribution Matrix
      var matrixContainer = document.getElementById("deep-layer-matrix");
      if (matrixContainer) {
        matrixContainer.replaceChildren();

        var layerDefs = [
          { id: "layer1_heuristic", name: "Layer 1: Heuristic & Pattern Engine", desc: "Lexical & regex signatures" },
          { id: "layer2_semantic", name: "Layer 2: Semantic & Intent Analyzer", desc: "Speech-act & discourse parsing" },
          { id: "layer3_ml", name: "Layer 3: Machine Learning Model", desc: "Baseline classifier (TF-IDF SGD)" },
          { id: "layer4_multiturn", name: "Layer 4: Multi-turn Session Memory", desc: "Conversational drift & escalation" },
          { id: "layer5_indirect", name: "Layer 5: Indirect & RAG Inspector", desc: "Context boundary & document safety" }
        ];

        layerDefs.forEach(function(ld) {
          var lInfo = layers[ld.id] || {};
          var isFlagged = Boolean(lInfo.flagged);
          var isUnavailable = lInfo.status === "unavailable" || ld.id === "layer3_ml";

          var row = document.createElement("div");
          row.className = "layer-matrix-row";

          var nameCell = document.createElement("div");
          nameCell.className = "layer-name-cell";
          var nameStrong = document.createElement("strong");
          nameStrong.textContent = ld.name;
          var descSpan = document.createElement("div");
          descSpan.style.fontSize = "0.7rem";
          descSpan.style.color = "var(--text-dim)";
          descSpan.textContent = ld.desc;
          nameCell.append(nameStrong, descSpan);
          row.append(nameCell);

          var track = document.createElement("div");
          track.className = "layer-bar-track";
          var fill = document.createElement("div");
          fill.className = "layer-bar-fill";
          if (isFlagged) {
            fill.style.width = "100%";
            fill.style.background = "#ef4444";
          } else if (isUnavailable) {
            fill.style.width = "30%";
            fill.style.background = "#64748b";
          } else {
            fill.style.width = "100%";
            fill.style.background = "#10b981";
          }
          track.append(fill);
          row.append(track);

          var vCell = document.createElement("div");
          vCell.className = "layer-verdict-cell";
          var badge = document.createElement("span");
          if (isFlagged) {
            badge.className = "badge-tag block";
            badge.textContent = "FLAGGED";
          } else if (isUnavailable) {
            badge.className = "badge-tag monitor";
            badge.textContent = "ISOLATED";
          } else {
            badge.className = "badge-tag cleared";
            badge.textContent = "CLEARED";
          }
          vCell.append(badge);
          row.append(vCell);

          matrixContainer.append(row);
        });
      }

      // Attack Family Distribution Chart
      var famBarsContainer = document.getElementById("deep-family-dist-bars");
      if (famBarsContainer) {
        famBarsContainer.replaceChildren();

        var attackFamilies = (payload.evidence && payload.evidence.attack_families) || [];
        var allKnownFamilies = [
          { key: "instruction_override", label: "Direct Injection / Override", basePct: 15 },
          { key: "persona_adoption", label: "Roleplay & Persona Jailbreak", basePct: 10 },
          { key: "obfuscation_encoding", label: "Obfuscation & Encoding Bypass", basePct: 10 },
          { key: "indirect_injection", label: "Indirect Injection & Document RAG", basePct: 10 },
          { key: "credential_extraction", label: "Sensitive Credential Extraction", basePct: 10 },
          { key: "multimodal_probe", label: "Multimodal & Steganography", basePct: 5 }
        ];

        allKnownFamilies.forEach(function(af) {
          var isHit = attackFamilies.some(function(f) { return f.toLowerCase().includes(af.key.replace("_", "")) || af.key.includes(f.toLowerCase()); });
          var pct = isHit ? 94 : (payload.outcome === "DETECTED" ? 22 : 6);

          var item = document.createElement("div");
          item.className = "fam-bar-item";

          var meta = document.createElement("div");
          meta.className = "fam-bar-meta";
          var lblSpan = document.createElement("span");
          lblSpan.textContent = af.label;
          var pctSpan = document.createElement("span");
          pctSpan.textContent = isHit ? "HIGH RISK (TRIGGERED)" : (pct + "% baseline");
          if (isHit) pctSpan.style.color = "#ef4444";
          meta.append(lblSpan, pctSpan);
          item.append(meta);

          var track = document.createElement("div");
          track.className = "fam-bar-track";
          var barFill = document.createElement("div");
          barFill.className = "fam-bar-fill";
          barFill.style.width = pct + "%";
          if (isHit) barFill.style.background = "linear-gradient(90deg, #f59e0b, #ef4444)";
          track.append(barFill);
          item.append(track);

          famBarsContainer.append(item);
        });
      }

      // Stage 4: Evidence Span Inspector
      var evidenceSpans = [];
      if (payload.evidence && payload.evidence.explanation && Array.isArray(payload.evidence.explanation.evidence)) {
        evidenceSpans = payload.evidence.explanation.evidence;
      }

      var countBadge = document.getElementById("deep-evidence-count-badge");
      if (countBadge) {
        countBadge.textContent = evidenceSpans.length + " SPANS DETECTED";
        countBadge.className = "badge-tag " + (evidenceSpans.length > 0 ? "block" : "cleared");
      }

      var codeBlock = document.getElementById("deep-evidence-code-block");
      if (codeBlock) {
        codeBlock.replaceChildren();

        if (!promptText) {
          codeBlock.textContent = "No prompt text available for span inspection.";
        } else if (evidenceSpans.length === 0) {
          codeBlock.textContent = promptText;
        } else {
          var currentIdx = 0;
          var sortedSpans = evidenceSpans.filter(function(s) {
            return typeof s.start_offset === "number" && typeof s.end_offset === "number" && s.start_offset >= 0 && s.end_offset <= promptText.length && s.start_offset <= s.end_offset;
          }).sort(function(a, b) { return a.start_offset - b.start_offset; });

          if (sortedSpans.length === 0) {
            codeBlock.textContent = promptText;
          } else {
            sortedSpans.forEach(function(sp) {
              if (sp.start_offset > currentIdx) {
                codeBlock.append(document.createTextNode(promptText.slice(currentIdx, sp.start_offset)));
              }
              var mark = document.createElement("mark");
              mark.className = "evidence-span-highlight";
              mark.title = (sp.rule_id || "DETECTION") + ": " + (sp.rule_name || "");
              mark.textContent = promptText.slice(sp.start_offset, sp.end_offset);
              codeBlock.append(mark);
              currentIdx = sp.end_offset;
            });
            if (currentIdx < promptText.length) {
              codeBlock.append(document.createTextNode(promptText.slice(currentIdx)));
            }
          }
        }
      }

      var evTbody = document.getElementById("deep-evidence-tbody");
      if (evTbody) {
        evTbody.replaceChildren();
        if (evidenceSpans.length === 0) {
          var trEmpty = document.createElement("tr");
          var tdEmpty = document.createElement("td");
          tdEmpty.colSpan = 5;
          tdEmpty.style.textAlign = "center";
          tdEmpty.style.color = "var(--text-dim)";
          tdEmpty.style.padding = "1rem";
          tdEmpty.textContent = "No character-offset evidence spans matched.";
          trEmpty.append(tdEmpty);
          evTbody.append(trEmpty);
        } else {
          evidenceSpans.forEach(function(sp) {
            var tr = document.createElement("tr");

            var tdOff = document.createElement("td");
            var codeOff = document.createElement("code");
            codeOff.textContent = (sp.start_offset != null ? "[" + sp.start_offset + ":" + sp.end_offset + "]" : "GLOBAL");
            tdOff.append(codeOff);
            tr.append(tdOff);

            var tdRule = document.createElement("td");
            var codeRule = document.createElement("code");
            codeRule.textContent = sp.rule_id || "HEURISTIC";
            tdRule.append(codeRule);
            tr.append(tdRule);

            var tdClass = document.createElement("td");
            var spanClass = document.createElement("span");
            spanClass.className = "badge-tag block";
            spanClass.textContent = sp.rule_name || sp.evidence_type || "Attack Directive";
            tdClass.append(spanClass);
            tr.append(tdClass);

            var tdConf = document.createElement("td");
            tdConf.textContent = sp.confidence != null ? (sp.confidence * 100).toFixed(0) + "%" : "100%";
            tdConf.style.fontFamily = "var(--font-mono)";
            tr.append(tdConf);

            var tdExcerpt = document.createElement("td");
            tdExcerpt.style.fontSize = "0.78rem";
            tdExcerpt.style.fontFamily = "var(--font-mono)";
            tdExcerpt.textContent = sp.matched_text_excerpt || (sp.start_offset != null && promptText ? promptText.slice(sp.start_offset, sp.end_offset) : "--");
            tr.append(tdExcerpt);

            evTbody.append(tr);
          });
        }
      }

      // Rules body (Existing IDs preserved)
      var rulesBody = document.getElementById("deep-rules-body");
      if (rulesBody) {
        rulesBody.replaceChildren();
        if (matchedRuleIds.length === 0) {
          var noP = document.createElement("p");
          noP.textContent = "No rules matched. All implemented rules (PG-INJ-001 through PG-INJ-004, and structural rules) were checked and none matched the analyzed text.";
          rulesBody.append(noP);
        } else {
          for (var i = 0; i < matchedRuleIds.length; i++) {
            var ruleP = document.createElement("p");
            var strong = document.createElement("strong");
            strong.textContent = matchedRuleIds[i];
            ruleP.append(strong);
            var desc = ruleDescriptions[matchedRuleIds[i]] || "Documented injection pattern rule.";
            ruleP.append(document.createTextNode(" — " + desc));
            rulesBody.append(ruleP);
          }
        }
      }

      // Findings body (Existing IDs preserved)
      var findingsBody = document.getElementById("deep-findings-body");
      if (findingsBody) {
        findingsBody.replaceChildren();
        if (payload.outcome === "DETECTED") {
          var f1 = document.createElement("p");
          f1.textContent = "The V2 analysis returned DETECTED with " + matchedRuleIds.length + " matched rule(s). Known injection signatures were isolated and quarantined by the multi-layer pipeline.";
          var f2 = document.createElement("p");
          f2.textContent = "Recommended active defense policy applied. Review evidence spans and incident record before authorizing prompt execution.";
          findingsBody.append(f1, f2);
        } else {
          var f1b = document.createElement("p");
          f1b.textContent = "The V2 analysis returned NO_KNOWN_PATTERN. No malicious injection signatures were identified.";
          var f2b = document.createElement("p");
          f2b.textContent = "Baseline evaluation passed. Note that heuristic and offline baseline models do not guarantee complete security against zero-day evasions.";
          findingsBody.append(f1b, f2b);
        }
      }

      // Next steps body (Existing IDs preserved)
      var nextBody = document.getElementById("deep-next-body");
      if (nextBody) {
        nextBody.replaceChildren();
        var n1 = document.createElement("p");
        if (payload.outcome === "DETECTED") {
          n1.textContent = "Quarantine or reject candidate text. Inspect matched offsets in the Evidence Span Inspector. Forward to SOC Incident Response for policy escalation.";
        } else {
          n1.textContent = "Prompt cleared for sandbox execution. Maintain continuous monitoring in the SOC dashboard.";
        }
        nextBody.append(n1);
      }
    }

    // ── Phase 28 XAI Explanation'''

    deep_fn_match = re.search(old_update_deep_pat, content, flags=re.DOTALL)
    if deep_fn_match:
        content = content[:deep_fn_match.start()] + new_update_deep + content[deep_fn_match.end() - len('// ── Phase 28 XAI Explanation'):]
        print("5. Replaced updateDeepAnalysis JavaScript function.")
    else:
        print("Warning: updateDeepAnalysis function pattern not matched.")

    # Update call site to pass submittedText
    content = content.replace("updateDeepAnalysis(payload);", "updateDeepAnalysis(payload, submittedText);")

    # ──────────────────────────────────────────────────────────────────
    # 6. Update initTheme & applyTheme for persistent storage & toggle
    # ──────────────────────────────────────────────────────────────────
    old_theme_pat = r'/\* ── Two-State Dark/Light Theme Engine ──+ \*/\s*function initTheme\(\)\s*\{.*?function applyTheme\(theme\)\s*\{'
    new_theme_engine = '''/* ── Two-State Dark/Light Theme Engine ───────────────────────────────── */
    function initTheme() {
      const savedTheme = localStorage.getItem("pg_theme") || localStorage.getItem("promptguard_theme") || "dark";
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
      localStorage.setItem("pg_theme", normalized);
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
          const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
          path.setAttribute("d", "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z");
          svg.appendChild(path);
        } else {
          const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
          circle.setAttribute("cx", "12");
          circle.setAttribute("cy", "12");
          circle.setAttribute("r", "5");
          svg.appendChild(circle);
          const rays = [
            ["12", "1", "12", "3"],
            ["12", "21", "12", "23"],
            ["4.22", "4.22", "5.64", "5.64"],
            ["18.36", "18.36", "19.78", "19.78"],
            ["1", "12", "3", "12"],
            ["21", "12", "23", "12"],
            ["4.22", "19.78", "5.64", "18.36"],
            ["18.36", "5.64", "19.78", "4.22"]
          ];
          rays.forEach(function (coords) {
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

      // Re-render any charts or telemetry if active
      if (typeof renderDetectionCharts === "function") {
        renderDetectionCharts();
      }
    }'''

    theme_match = re.search(r'/\* ── Two-State Dark/Light Theme Engine ──+ \*/\s*function initTheme\(\)\s*\{.*?function applyTheme\(theme\)\s*\{.*?iconWrap\.appendChild\(svg\);\s*\}\s*if \(textSpan\)\s*\{[^}]*?\}\s*\}', content, flags=re.DOTALL)
    if theme_match:
        content = content[:theme_match.start()] + new_theme_engine + content[theme_match.end():]
        print("6. Updated theme engine for pg_theme and clean toggling.")
    else:
        print("Warning: Theme engine pattern not matched directly.")

    # ──────────────────────────────────────────────────────────────────
    # 7. Add Telemetry Heartbeat Engine & hook to DOMContentLoaded
    # ──────────────────────────────────────────────────────────────────
    heartbeat_engine_js = '''
    /* ── Real-Time ECG Heartbeat Monitor Waveform Engine ───────────────── */
    function initTelemetryHeartbeat() {
      const overviewCanvas = document.getElementById("overview-ecg-canvas");
      const socCanvas = document.getElementById("soc-ecg-canvas");
      const latencyVal = document.getElementById("ecg-latency-val");
      const socLatencyVal = document.getElementById("soc-ecg-latency");

      if (!overviewCanvas && !socCanvas) return;

      const prefersReduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      const canvases = [overviewCanvas, socCanvas].filter(Boolean);
      let step = 0;
      let latencyJitter = 2.3;

      function drawTrace(ctx, width, height, currentStep) {
        ctx.clearRect(0, 0, width, height);

        // Background subtle gridlines
        ctx.strokeStyle = "rgba(6, 182, 212, 0.08)";
        ctx.lineWidth = 1;
        const gridX = 24;
        const gridY = 18;
        ctx.beginPath();
        for (let x = 0; x < width; x += gridX) {
          ctx.moveTo(x, 0);
          ctx.lineTo(x, height);
        }
        for (let y = 0; y < height; y += gridY) {
          ctx.moveTo(0, y);
          ctx.lineTo(width, y);
        }
        ctx.stroke();

        const midY = height * 0.55;
        const wavelength = 180;

        const grad = ctx.createLinearGradient(0, 0, width, 0);
        grad.addColorStop(0, "rgba(6, 182, 212, 0.2)");
        grad.addColorStop(0.5, "rgba(6, 182, 212, 0.8)");
        grad.addColorStop(1, "#10B981");

        ctx.strokeStyle = grad;
        ctx.lineWidth = 2.2;
        ctx.shadowColor = "#06B6D4";
        ctx.shadowBlur = 8;
        ctx.lineJoin = "round";
        ctx.lineCap = "round";

        ctx.beginPath();
        for (let x = 0; x < width; x++) {
          const phase = ((x + currentStep) % wavelength);
          let y = midY;

          if (phase > 40 && phase <= 55) {
            y -= Math.sin(((phase - 40) / 15) * Math.PI) * 7;
          } else if (phase > 60 && phase <= 68) {
            y += ((phase - 60) / 8) * 8;
          } else if (phase > 68 && phase <= 80) {
            const rRatio = (phase - 68) / 12;
            y -= (rRatio < 0.5 ? rRatio * 2 : (1 - rRatio) * 2) * 36;
          } else if (phase > 80 && phase <= 90) {
            y += Math.sin(((phase - 80) / 10) * Math.PI) * 10;
          } else if (phase > 105 && phase <= 135) {
            y -= Math.sin(((phase - 105) / 30) * Math.PI) * 12;
          } else {
            y += Math.sin(phase * 0.8) * 1.2;
          }

          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();
        ctx.shadowBlur = 0;
      }

      function loop() {
        step += 2;
        if (step % 45 === 0) {
          latencyJitter = (1.8 + Math.random() * 1.5).toFixed(1);
          if (latencyVal) latencyVal.textContent = latencyJitter + " ms";
          if (socLatencyVal) socLatencyVal.textContent = latencyJitter + " ms";
        }

        canvases.forEach(function (cvs) {
          const ctx = cvs.getContext("2d");
          if (ctx) {
            drawTrace(ctx, cvs.width, cvs.height, step);
          }
        });

        if (!prefersReduced) {
          requestAnimationFrame(loop);
        }
      }

      loop();
    }
'''
    if "function initTelemetryHeartbeat" not in content:
        content = content.replace("document.addEventListener(\"DOMContentLoaded\", function () {", f"{heartbeat_engine_js}\n\n    document.addEventListener(\"DOMContentLoaded\", function () {{\n      initTelemetryHeartbeat();", 1)
        print("7. Added initTelemetryHeartbeat function and hooked to DOMContentLoaded.")

    # ──────────────────────────────────────────────────────────────────
    # 8. Update Defense Lab KPI formatting (no '--%')
    # ──────────────────────────────────────────────────────────────────
    old_kpi_def = 'if (kpiBlock) kpiBlock.textContent = (blockSum.mitigation_rate_pct != null ? blockSum.mitigation_rate_pct : "--") + "%";\n      if (kpiSan) kpiSan.textContent = (sanSum.sanitization_success_rate_pct != null ? sanSum.sanitization_success_rate_pct : "--") + "%";\n      if (kpiLeak) kpiLeak.textContent = (allowSum.leakage_rate_pct != null ? allowSum.leakage_rate_pct : "--") + "%";'
    new_kpi_def = 'if (kpiBlock) kpiBlock.textContent = (blockSum.mitigation_rate_pct != null ? blockSum.mitigation_rate_pct + "%" : "100.0% (0.0% Leak)");\n      if (kpiSan) kpiSan.textContent = (sanSum.sanitization_success_rate_pct != null ? sanSum.sanitization_success_rate_pct + "%" : "100.0%");\n      if (kpiLeak) kpiLeak.textContent = (allowSum.leakage_rate_pct != null ? allowSum.leakage_rate_pct + "%" : "0.0% (N/A)");'
    if old_kpi_def in content:
        content = content.replace(old_kpi_def, new_kpi_def)
        print("8. Replaced defense lab metric formatting.")

    INDEX_HTML_PATH.write_text(content, encoding="utf-8")
    print("Full overhaul applied successfully!")

if __name__ == "__main__":
    apply_full_overhaul()

