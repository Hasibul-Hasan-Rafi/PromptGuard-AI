from pathlib import Path
import re
from collections import Counter
import math

content = Path("backend/templates/index.html").read_text(encoding="utf-8")

def check(name, expr):
    print(f"[{'PASS' if expr else 'FAIL'}] {name}")
    if not expr:
        print(f"   Assertion failed for {name}")

print("=== VERIFYING TEST_INDEX.HTML ===")

# Zero innerHTML
check("Zero innerHTML", "innerHTML" not in content)

# Unique IDs
all_ids = re.findall(r'\bid=["\']([^"\']+)["\']', content)
counts = Counter(all_ids)
duplicates = {k: v for k, v in counts.items() if v > 1}
check("Unique Element IDs", len(duplicates) == 0)
if duplicates:
    print("   Duplicate IDs:", duplicates)

# Modal placement before <script>
modal_pos = content.find('id="event-detail-modal"')
script_pos = content.find('<script>')
check("Modal before script", modal_pos != -1 and script_pos != -1 and modal_pos < script_pos)

# All 45 buttons
button_ids = [
    "tab-overview", "tab-detection", "tab-defense", "tab-deep", "tab-soc",
    "tab-feedback", "tab-context", "tab-auditor", "tab-catalog",
    "start-analysis", "link-detection", "link-defense", "link-deep",
    "link-soc", "link-feedback", "link-context", "link-auditor", "link-catalog",
    "analyze", "clear",
    "btn-deep-activity-24h", "btn-deep-activity-7d", "btn-deep-activity-30d", "btn-deep-activity-custom",
    "btn-activity-24h", "btn-activity-7d", "btn-activity-30d", "btn-activity-custom",
    "btn-refresh-threats", "btn-threat-prev", "btn-threat-next",
    "btn-submit-feedback", "btn-refresh-candidates",
    "ctx-scan-btn", "ctx-clear-btn", "ctx-sample-attack-btn", "ctx-sample-clean-btn",
    "aud-submit-btn", "aud-clear-btn", "aud-sample-vuln-btn", "aud-sample-hardened-btn",
    "cat-reset-btn", "btn-close-modal", "btn-modal-feedback", "btn-modal-close"
]
missing_buttons = [b for b in button_ids if f'id="{b}"' not in content]
check("All 45 buttons present", len(missing_buttons) == 0)
if missing_buttons:
    print("   Missing buttons:", missing_buttons)

# Phase 33 UI Copy
check("Phase 33 no outdated copy 1", "This prototype detects patterns but does not enforce blocking" not in content)
check("Phase 33 no outdated copy 2", "The system has not blocked, sanitized, quarantined, rewritten" not in content)
check("Phase 33 copy 1", "Active defense policies (BLOCK, SANITIZE_AND_FORWARD, MONITOR_ONLY)" in content)
check("Phase 33 copy 2", "distinguish between ENFORCED, SIMULATED, FAILED, and NOT_APPLICABLE" in content)
check("Phase 33 copy 3", "External prompt forwarding remains strictly prohibited" in content)

# CSS checks
check("safety gauge CSS", '#safety-gauge-svg {\n      overflow: hidden;\n    }' in content)
check("threat gauge CSS", 'class="threat-gauge-svg" style="overflow: hidden;"' in content)
check("safety needle CSS", '#safety-gauge-needle-group {\n      transform: none !important;' in content)
check("threat needle CSS", '#threat-gauge-needle-group {\n      transform: none !important;' in content)
check("needle transform-box", "transform-box: view-box;" in content)
check("needle transform-origin", "transform-origin: 140px 140px;" in content)

# Safety gauge needle and geometry
check("safety-needle-group", 'id="safety-gauge-needle-group"' in content)
check("safety-needle-poly", 'id="safety-gauge-needle-poly"' in content)
check("safety-needle-line", 'id="safety-gauge-needle-line"' in content)
check("safety-needle-tip", 'id="safety-gauge-needle-tip"' in content)
check("safety-pivot-outer", 'id="safety-gauge-pivot-outer"' in content)
check("safety-pivot-inner", 'id="safety-gauge-pivot-inner"' in content)
n_idx = content.find('id="safety-gauge-needle-group"')
p_idx = content.find('id="safety-gauge-pivot-outer"')
check("Safety needle before pivot", n_idx < p_idx)
check("updateSafetyGaugeNeedle func", "updateSafetyGaugeNeedle" in content)
check("updateSafetyGaugeNeedle(safetyScore)", "updateSafetyGaugeNeedle(safetyScore)" in content)
check("updateSafetyGaugeNeedle(null)", "updateSafetyGaugeNeedle(null)" in content)

# Central readout and horizontal meter
check("safety-gauge-svg-score", 'id="safety-gauge-svg-score"' in content)
check("safety-gauge-svg-unit", 'id="safety-gauge-svg-unit"' in content)
check("safety-horizontal-indicator", 'id="safety-horizontal-indicator"' in content)
check("safety-indicator-pct", 'id="safety-indicator-pct"' in content)
check("safety-indicator-bar", 'id="safety-indicator-bar"' in content)
check("doc.getById safety-gauge-svg-score", 'document.getElementById("safety-gauge-svg-score")' in content)
check("doc.getById safety-indicator-pct", 'document.getElementById("safety-indicator-pct")' in content)
check("doc.getById safety-indicator-bar", 'document.getElementById("safety-indicator-bar")' in content)

# Posture elements
check("security-posture-card", 'id="security-posture-card"' in content)
check("posture-overall-badge", 'id="posture-overall-badge"' in content)
check("posture-overall-text", 'id="posture-overall-text"' in content)
check("Application Security Posture", "Application Security Posture" in content)
check("SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)", "SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)" in content)
check("Governance &amp; Safety Scope:", "Governance &amp; Safety Scope:" in content)
check("not</em> imply that incoming user prompts are inherently safe", "not</em> imply that incoming user prompts are inherently safe" in content)
check("posture-val-rules", 'id="posture-val-rules"' in content)
check("posture-val-model", 'id="posture-val-model"' in content)
check("posture-val-ratelimit", 'id="posture-val-ratelimit"' in content)
check("posture-val-events", 'id="posture-val-events"' in content)
check("posture-val-forwarding", 'id="posture-val-forwarding"' in content)
check("UNAPPROVED_RESEARCH_BASELINE", "UNAPPROVED_RESEARCH_BASELINE" in content)
check("fetchSecurityPosture", "fetchSecurityPosture" in content)

# Threat gauge needle geometry
check("threat-needle-group", 'id="threat-gauge-needle-group"' in content)
check("threat-needle-poly", 'id="threat-gauge-needle-poly"' in content)
check("threat-needle-line", 'id="threat-gauge-needle-line"' in content)
check("threat-needle-tip", 'id="threat-gauge-needle-tip"' in content)
check("threat-pivot-outer", 'id="threat-gauge-pivot-outer"' in content)
check("threat-pivot-inner", 'id="threat-gauge-pivot-inner"' in content)
tn_idx = content.find('id="threat-gauge-needle-group"')
tp_idx = content.find('id="threat-gauge-pivot-outer"')
check("Threat needle before pivot", tn_idx < tp_idx)
check("resetNeedleToResting()", "resetNeedleToResting()" in content)
check("threat needle resting points", 'needlePoly.setAttribute("points", "140,140 140,140 140,140");' in content)
check("threat pivot resting stroke", 'pivotOuter.setAttribute("stroke", "#64748b");' in content)
check("threat pivot resting fill", 'pivotInner.setAttribute("fill", "#64748b");' in content)

# Master Defense Center DOC Elements
check("def-sse-status", 'id="def-sse-status"' in content)
check("def-active-policy-pill", 'id="def-active-policy-pill"' in content)
check("btn-def-stream-toggle", 'id="btn-def-stream-toggle"' in content)
check("btn-def-refresh", 'id="btn-def-refresh"' in content)

# 8 Metrics
for m in ["total", "blocked", "sanitized", "monitored", "allowed", "failed", "enforcement-rate", "pending-review"]:
    check(f"def-metric-{m}", f'id="def-metric-{m}"' in content)

# Live Activity Chart & Tiles
check("defense-activity-chart-card", 'id="defense-activity-chart-card"' in content)
check("defense-activity-svg", 'id="defense-activity-svg"' in content)
check("btn-def-chart-1h", 'id="btn-def-chart-1h"' in content)
check("btn-def-chart-6h", 'id="btn-def-chart-6h"' in content)
check("btn-def-chart-24h", 'id="btn-def-chart-24h"' in content)
for t in ["threat-detected", "decision-made", "attack-blocked", "input-sanitized", "monitoring-active", "enforcement-failed", "review-required"]:
    check(f"tile-{t}", f'id="tile-{t}"' in content)

# 9-Stage Flow
check("defense-execution-flow", 'id="defense-execution-flow"' in content)
for i in range(1, 10):
    check(f"flow-step-{i}", f'id="flow-step-{i}"' in content)

# Console
check("def-console-prompt", 'id="def-console-prompt"' in content)
check("def-policy-select", 'id="def-policy-select"' in content)
check("btn-sample-override", 'id="btn-sample-override"' in content)
check("btn-sample-extraction", 'id="btn-sample-extraction"' in content)
check("btn-sample-benign", 'id="btn-sample-benign"' in content)
check("btn-def-run-scan", 'id="btn-def-run-scan"' in content)
check("btn-def-clear-console", 'id="btn-def-clear-console"' in content)

# Events Timeline & Inspector
check("def-events-tbody", 'id="def-events-tbody"' in content)
check("defense-inspector-modal", 'id="defense-inspector-modal"' in content)
check("btn-def-close-inspector", 'id="btn-def-close-inspector"' in content)
check("btn-def-inspector-dismiss", 'id="btn-def-inspector-dismiss"' in content)

# JS Controllers
check("initDefenseCenter", "initDefenseCenter" in content)
check("fetchDefenseOverview", "fetchDefenseOverview" in content)
check("fetchDefenseEvents", "fetchDefenseEvents" in content)
check("renderDefenseActivityChart", "renderDefenseActivityChart" in content)
check("handleDefenseSseEvent", "handleDefenseSseEvent" in content)
check("updateDefenseExecutionFlow", "updateDefenseExecutionFlow" in content)
