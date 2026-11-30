from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")

def check(name, sub):
    found = sub in content
    print(f"[{'OK' if found else 'FAIL'}] {name}")
    if not found:
        print(f"   Missing: {repr(sub)}")

print("--- Checking failing tests in index.html ---")
# test_modal_placement_before_script
modal_pos = content.find('id="event-detail-modal"')
script_pos = content.find('<script>')
print(f"modal_pos: {modal_pos}, script_pos: {script_pos}, less: {modal_pos < script_pos if (modal_pos != -1 and script_pos != -1) else False}")

# test_safety_gauge_needle_bounds_and_no_disclaimer_overlap
check("safety-gauge-svg CSS", '#safety-gauge-svg {\n      overflow: hidden;\n    }')
check("threat-gauge-svg style", 'class="threat-gauge-svg" style="overflow: hidden;"')
check("safety needle group CSS", '#safety-gauge-needle-group {\n      transform: none !important;')
check("safety needle style", 'style="transform: none !important;"')
check("group.style.transform", 'group.style.transform = "none";')
check("points resting", 'if (poly) poly.setAttribute("points", "140,140 140,140 140,140");')
check("stroke resting", 'if (pivotOuter) pivotOuter.setAttribute("stroke", "#64748b");')
check("fill resting", 'if (pivotInner) pivotInner.setAttribute("fill", "#64748b");')

# test_safety_gauge_needle_geometry_and_alignment
check("id=safety-gauge-needle-group", 'id="safety-gauge-needle-group"')
check("id=safety-gauge-needle-poly", 'id="safety-gauge-needle-poly"')
check("id=safety-gauge-needle-line", 'id="safety-gauge-needle-line"')
check("id=safety-gauge-needle-tip", 'id="safety-gauge-needle-tip"')
check("id=safety-gauge-pivot-outer", 'id="safety-gauge-pivot-outer"')
check("id=safety-gauge-pivot-inner", 'id="safety-gauge-pivot-inner"')
check("transform-box: view-box;", "transform-box: view-box;")
check("transform-origin: 140px 140px;", "transform-origin: 140px 140px;")
check("updateSafetyGaugeNeedle", "updateSafetyGaugeNeedle")
check("updateSafetyGaugeNeedle(safetyScore)", "updateSafetyGaugeNeedle(safetyScore)")
check("updateSafetyGaugeNeedle(null)", "updateSafetyGaugeNeedle(null)")

# test_security_posture_elements_present
check("id=security-posture-card", 'id="security-posture-card"')
check("id=posture-overall-badge", 'id="posture-overall-badge"')
check("id=posture-overall-text", 'id="posture-overall-text"')
check("Application Security Posture", "Application Security Posture")
check("SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)", "SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)")
check("Governance &amp; Safety Scope:", "Governance &amp; Safety Scope:")
check("not</em> imply that incoming user prompts are inherently safe", "not</em> imply that incoming user prompts are inherently safe")
check("id=posture-val-rules", 'id="posture-val-rules"')
check("id=posture-val-model", 'id="posture-val-model"')
check("id=posture-val-ratelimit", 'id="posture-val-ratelimit"')
check("id=posture-val-events", 'id="posture-val-events"')
check("id=posture-val-forwarding", 'id="posture-val-forwarding"')
check("UNAPPROVED_RESEARCH_BASELINE", "UNAPPROVED_RESEARCH_BASELINE")
check("fetchSecurityPosture", "fetchSecurityPosture")

# test_security_posture_gauge_central_readout_and_horizontal_meter
check("id=safety-gauge-svg-score", 'id="safety-gauge-svg-score"')
check("id=safety-gauge-svg-unit", 'id="safety-gauge-svg-unit"')
check("id=safety-horizontal-indicator", 'id="safety-horizontal-indicator"')
check("id=safety-indicator-pct", 'id="safety-indicator-pct"')
check("id=safety-indicator-bar", 'id="safety-indicator-bar"')
check('doc.getById("safety-gauge-svg-score")', 'document.getElementById("safety-gauge-svg-score")')
check('doc.getById("safety-indicator-pct")', 'document.getElementById("safety-indicator-pct")')
check('doc.getById("safety-indicator-bar")', 'document.getElementById("safety-indicator-bar")')

# test_threat_risk_gauge_needle_geometry_and_alignment
check("id=threat-gauge-needle-group", 'id="threat-gauge-needle-group"')
check("id=threat-gauge-needle-poly", 'id="threat-gauge-needle-poly"')
check("id=threat-gauge-needle-line", 'id="threat-gauge-needle-line"')
check("id=threat-gauge-needle-tip", 'id="threat-gauge-needle-tip"')
check("id=threat-gauge-pivot-outer", 'id="threat-gauge-pivot-outer"')
check("id=threat-gauge-pivot-inner", 'id="threat-gauge-pivot-inner"')
check("threat needle CSS transform", '#threat-gauge-needle-group {\n      transform: none !important;')
check("needleGroup.style.transform", 'needleGroup.style.transform = "none";')
check("resetNeedleToResting()", 'resetNeedleToResting()')
check("needlePoly resting points", 'needlePoly.setAttribute("points", "140,140 140,140 140,140");')
check("pivotOuter resting stroke", 'pivotOuter.setAttribute("stroke", "#64748b");')
check("pivotInner resting fill", 'pivotInner.setAttribute("fill", "#64748b");')

