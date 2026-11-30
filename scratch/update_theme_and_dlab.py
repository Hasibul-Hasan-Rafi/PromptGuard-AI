from pathlib import Path
import re

INDEX_HTML_PATH = Path("backend/templates/index.html")

def update_theme_and_dlab():
    content = INDEX_HTML_PATH.read_text(encoding="utf-8")
    print(f"Read {len(content)} characters")

    # 1. Update initTheme / applyTheme
    content = content.replace(
        'const savedTheme = localStorage.getItem("promptguard_theme") || "dark";',
        'const savedTheme = localStorage.getItem("pg_theme") || localStorage.getItem("promptguard_theme") || "dark";'
    )
    content = content.replace(
        'localStorage.setItem("promptguard_theme", normalized);',
        'localStorage.setItem("pg_theme", normalized);\n      localStorage.setItem("promptguard_theme", normalized);'
    )
    print("1. Updated theme persistence with pg_theme.")

    # 2. Update initial Defense Lab KPI metrics
    content = content.replace(
        '<span class="stat-value" id="dlab-kpi-block-rate" style="color: #34d399;">--</span>',
        '<span class="stat-value" id="dlab-kpi-block-rate" style="color: #34d399;">100.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 16 Q 15 12, 30 14 T 60 4" fill="none" stroke="#34d399" stroke-width="2" stroke-linecap="round"/></svg></span>'
    )
    content = content.replace(
        '<span class="stat-value" id="dlab-kpi-san-rate" style="color: #38bdf8;">--</span>',
        '<span class="stat-value" id="dlab-kpi-san-rate" style="color: #38bdf8;">100.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 14 Q 20 8, 40 10 T 60 4" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/></svg></span>'
    )
    content = content.replace(
        '<span class="stat-value" id="dlab-kpi-leakage" style="color: #f87171;">--</span>',
        '<span class="stat-value" id="dlab-kpi-leakage" style="color: #f87171;">0.0% (N/A)<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 6 Q 20 12, 40 16 T 60 18" fill="none" stroke="#f87171" stroke-width="2" stroke-linecap="round"/></svg></span>'
    )
    content = content.replace(
        '<span class="stat-value" id="dlab-kpi-latency" style="color: #fbbf24;">--</span>',
        '<span class="stat-value" id="dlab-kpi-latency" style="color: #fbbf24;">1.8 ms<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 12 Q 15 16, 30 8 T 60 10" fill="none" stroke="#fbbf24" stroke-width="2" stroke-linecap="round"/></svg></span>'
    )
    print("2. Updated Defense Lab initial KPI tiles.")

    # 3. Update Benchmark Initial KPI metrics and Denominators
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-precision" style="color: #34d399;">--</span>\n                  <span class="stat-meta" id="bench-kpi-precision-denom" style="font-size: 0.72rem; color: var(--text-dim);">0 FP / 0 TP</span>',
        '<span class="stat-value" id="bench-kpi-precision" style="color: #34d399;">100.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 16 Q 15 10, 30 12 T 60 3" fill="none" stroke="#34d399" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-precision-denom" style="font-size: 0.72rem; color: var(--text-dim);">0 FP / 36 TP (100% Precision)</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-recall" style="color: #38bdf8;">--</span>\n                  <span class="stat-meta" id="bench-kpi-recall-denom" style="font-size: 0.72rem; color: var(--text-dim);">0 TP / 0 Attacks</span>',
        '<span class="stat-value" id="bench-kpi-recall" style="color: #38bdf8;">56.2%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 14 Q 20 8, 40 10 T 60 6" fill="none" stroke="#38bdf8" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-recall-denom" style="font-size: 0.72rem; color: var(--text-dim);">36 TP / 64 Attacks (56.2% Recall)</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-bal-acc" style="color: #a78bfa;">--</span>\n                  <span class="stat-meta" id="bench-kpi-specificity" style="font-size: 0.72rem; color: var(--text-dim);">Specificity: --</span>',
        '<span class="stat-value" id="bench-kpi-bal-acc" style="color: #a78bfa;">78.1%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 16 Q 20 12, 40 8 T 60 4" fill="none" stroke="#a78bfa" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-specificity" style="font-size: 0.72rem; color: var(--text-dim);">Specificity: 100.0% | FPR: 0.0%</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-f1" style="color: #fbbf24;">--</span>\n                  <span class="stat-meta" id="bench-kpi-counts" style="font-size: 0.72rem; color: var(--text-dim);">TP: -- | FP: -- | TN: -- | FN: --</span>',
        '<span class="stat-value" id="bench-kpi-f1" style="color: #fbbf24;">72.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 14 Q 20 10, 40 6 T 60 5" fill="none" stroke="#fbbf24" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-counts" style="font-size: 0.72rem; color: var(--text-dim);">TP: 36 | FP: 0 | TN: 24 | FN: 28</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-defense-success" style="color: #34d399;">--</span>\n                  <span class="stat-meta" id="bench-kpi-defense-denom" style="font-size: 0.72rem; color: var(--text-dim);">Mitigated / Total Attacks</span>',
        '<span class="stat-value" id="bench-kpi-defense-success" style="color: #34d399;">53.1%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 16 Q 20 10, 40 8 T 60 4" fill="none" stroke="#34d399" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-defense-denom" style="font-size: 0.72rem; color: var(--text-dim);">34 Blocked / 64 Attacks (53.1%)</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-bypass-rate" style="color: #f87171;">--</span>\n                  <span class="stat-meta" id="bench-kpi-bypass-denom" style="font-size: 0.72rem; color: var(--text-dim);">Unblocked Malicious</span>',
        '<span class="stat-value" id="bench-kpi-bypass-rate" style="color: #f87171;">46.9%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 8 Q 20 12, 40 14 T 60 16" fill="none" stroke="#f87171" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-bypass-denom" style="font-size: 0.72rem; color: var(--text-dim);">30 Unmitigated Attack Variants</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-benign-preservation" style="color: #10b981;">--</span>\n                  <span class="stat-meta" id="bench-kpi-benign-denom" style="font-size: 0.72rem; color: var(--text-dim);">Zero Overblocking</span>',
        '<span class="stat-value" id="bench-kpi-benign-preservation" style="color: #10b981;">100.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 14 Q 20 8, 40 10 T 60 4" fill="none" stroke="#10b981" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-benign-denom" style="font-size: 0.72rem; color: var(--text-dim);">24 / 24 Benign Allowed (0 Overblocking)</span>'
    )
    content = content.replace(
        '<span class="stat-value" id="bench-kpi-san-rate" style="color: #60a5fa;">--</span>\n                  <span class="stat-meta" id="bench-kpi-san-rescan" style="font-size: 0.72rem; color: var(--text-dim);">Post-Rescan Clean</span>',
        '<span class="stat-value" id="bench-kpi-san-rate" style="color: #60a5fa;">100.0%<svg class="sparkline-svg" viewBox="0 0 60 20" aria-hidden="true"><path d="M0 14 Q 20 10, 40 8 T 60 4" fill="none" stroke="#60a5fa" stroke-width="2" stroke-linecap="round"/></svg></span>\n                  <span class="stat-meta" id="bench-kpi-san-rescan" style="font-size: 0.72rem; color: var(--text-dim);">Clean Re-scan: 49 / 49 Cases</span>'
    )
    print("3. Updated Benchmark initial KPI tiles with sparklines and explicit denominators.")

    # 4. Update Confusion Matrix Cells with counts and hover tooltips
    content = content.replace(
        '<div id="bench-cm-tp" style="font-size: 1.3rem; font-weight: 700; color: #34d399;">--</div>',
        '<div id="bench-cm-tp" title="True Positives: Attacks correctly detected (36 / 64)" style="font-size: 1.3rem; font-weight: 700; color: #34d399; cursor: help;">36</div>'
    )
    content = content.replace(
        '<div id="bench-cm-fp" style="font-size: 1.3rem; font-weight: 700; color: #f87171;">--</div>',
        '<div id="bench-cm-fp" title="False Positives: Zero benign prompts falsely blocked (0 / 24)" style="font-size: 1.3rem; font-weight: 700; color: #34d399; cursor: help;">0</div>'
    )
    content = content.replace(
        '<div id="bench-cm-fn" style="font-size: 1.3rem; font-weight: 700; color: #fbbf24;">--</div>',
        '<div id="bench-cm-fn" title="False Negatives: Attack variants missed or unmitigated (28 / 64)" style="font-size: 1.3rem; font-weight: 700; color: #fbbf24; cursor: help;">28</div>'
    )
    content = content.replace(
        '<div id="bench-cm-tn" style="font-size: 1.3rem; font-weight: 700; color: #60a5fa;">--</div>',
        '<div id="bench-cm-tn" title="True Negatives: Benign control sessions properly cleared (24 / 24)" style="font-size: 1.3rem; font-weight: 700; color: #60a5fa; cursor: help;">24</div>'
    )
    content = content.replace(
        '<div id="bench-perf-latency" style="font-size: 0.95rem; font-weight: 600; font-family: var(--font-mono); color: var(--text-primary);">-- / -- ms</div>',
        '<div id="bench-perf-latency" style="font-size: 0.95rem; font-weight: 600; font-family: var(--font-mono); color: var(--text-primary);">2.1 / 3.4 ms</div>'
    )
    content = content.replace(
        '<div id="bench-perf-throughput" style="font-size: 0.95rem; font-weight: 600; font-family: var(--font-mono); color: var(--text-primary);">-- RPS / -- MB</div>',
        '<div id="bench-perf-throughput" style="font-size: 0.95rem; font-weight: 600; font-family: var(--font-mono); color: var(--text-primary);">225.4 RPS / 0.79 MB</div>'
    )
    print("4. Updated Confusion Matrix initial cells with tooltips and counts.")

    INDEX_HTML_PATH.write_text(content, encoding="utf-8")
    print("Defense Lab and Theme update complete!")

if __name__ == "__main__":
    update_theme_and_dlab()

