with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    content = f.read()

# Fix 1: Section tag for panel-deep
bad_deep = '</section>id="panel-deep" role="tabpanel" aria-labelledby="tab-deep" tabindex="0" hidden>'
good_deep = '</section>\n\n        <!-- ── Deep Analysis Lab Panel ─────────────────────────────────── -->\n        <section id="panel-deep" role="tabpanel" aria-labelledby="tab-deep" tabindex="0" hidden>'

norm_content = content.replace("\r\n", "\n")
norm_bad_deep = bad_deep.replace("\r\n", "\n")

print("Found bad_deep?", norm_bad_deep in norm_content)

# Fix 2: fetchSecurityPosture readiness matching
old_fetch = """            const comp = data.components || {};

            // Rules
            if (valRules) valRules.textContent = "4 Implemented Rules (" + (comp.rules && comp.rules.status === "ready" ? "Active" : "Degraded") + ")";
            if (indRules) indRules.className = "posture-indicator " + (comp.rules && comp.rules.status === "ready" ? "ready" : "danger");

            // Model Governance
            if (valModel) {
              const modelGov = (comp.model && comp.model.governance_status) || "UNAPPROVED_RESEARCH_BASELINE";
              valModel.textContent = modelGov + " (Isolated Research)";
            }
            if (indModel) indModel.className = "posture-indicator warning";

            // Rate limiter
            const rlReachable = comp.rate_limiter && comp.rate_limiter.reachable !== false;
            if (valRate) {
              const rlBackend = (comp.rate_limiter && comp.rate_limiter.backend) || "in_memory";
              valRate.textContent = "Backend: " + rlBackend + " (" + (rlReachable ? "Reachable" : "UNREACHABLE") + ")";
            }
            if (indRate) indRate.className = "posture-indicator " + (rlReachable ? "ready" : "danger");

            // Event store
            const evReady = comp.event_store && comp.event_store.status === "ready";
            if (valEvents) {
              const evCap = (comp.event_store && comp.event_store.capacity) || 1000;
              const evStored = (comp.event_store && comp.event_store.stored_events) || 0;
              valEvents.textContent = "Privacy-Safe Ring Buffer (" + evStored + " / " + evCap + " events)";
            }
            if (indEvents) indEvents.className = "posture-indicator " + (evReady ? "ready" : "danger");

            // Forwarding
            if (valForwarding) valForwarding.textContent = "PROHIBITED (Local Evaluation Only)";
            if (indForwarding) indForwarding.className = "posture-indicator neutral";

            // Measure System Safety Score truthfully from defensive readiness:
            var safetyScore = 0;
            if (comp.rules && comp.rules.status === "ready") safetyScore += 35;
            if (rlReachable) safetyScore += 25;
            if (evReady) safetyScore += 25;
            if (resp.ok && (data.status === "ready" || data.status === "degraded")) safetyScore += 15;

            updateSafetyGaugeNeedle(safetyScore);"""

new_fetch = """            const comp = data.components || {};

            // Rules & Pipeline
            const rulesActive = !!((comp.pipeline && (comp.pipeline.status === "active" || comp.pipeline.deterministic_rules === true)) || (comp.rules && comp.rules.status === "ready"));
            if (valRules) valRules.textContent = "4 Implemented Rules (" + (rulesActive ? "Active" : "Degraded") + ")";
            if (indRules) indRules.className = "posture-indicator " + (rulesActive ? "ready" : "danger");

            // Model Governance
            if (valModel) {
              const modelGov = (comp.model_governance && comp.model_governance.governance_status) || (comp.model && comp.model.governance_status) || "UNAPPROVED_RESEARCH_BASELINE";
              valModel.textContent = modelGov + " (Isolated Research)";
            }
            if (indModel) indModel.className = "posture-indicator warning";

            // Rate limiter
            const rlReachable = !!(comp.rate_limiter && comp.rate_limiter.ready !== false && comp.rate_limiter.reachable !== false);
            if (valRate) {
              const rlBackend = (comp.rate_limiter && comp.rate_limiter.backend) || "in_memory";
              valRate.textContent = "Backend: " + rlBackend + " (" + (rlReachable ? "Reachable" : "UNREACHABLE") + ")";
            }
            if (indRate) indRate.className = "posture-indicator " + (rlReachable ? "ready" : "danger");

            // Event store
            const evReady = !!(comp.event_store && (comp.event_store.status === "active" || comp.event_store.status === "ready"));
            if (valEvents) {
              const evCap = (comp.event_store && comp.event_store.capacity) || 1000;
              const evStored = (comp.event_store && (comp.event_store.stored_events !== undefined ? comp.event_store.stored_events : 0)) || 0;
              valEvents.textContent = "Privacy-Safe Ring Buffer (" + evStored + " / " + evCap + " events)";
            }
            if (indEvents) indEvents.className = "posture-indicator " + (evReady ? "ready" : "danger");

            // Forwarding
            if (valForwarding) valForwarding.textContent = "PROHIBITED (Local Evaluation Only)";
            if (indForwarding) indForwarding.className = "posture-indicator neutral";

            // Measure System Safety Score truthfully from defensive readiness:
            var safetyScore = 0;
            if (rulesActive) safetyScore += 35;
            if (rlReachable) safetyScore += 25;
            if (evReady) safetyScore += 25;
            if (resp.ok && (data.status === "ready" || data.status === "degraded")) safetyScore += 15;

            updateSafetyGaugeNeedle(safetyScore);"""

norm_old_fetch = old_fetch.replace("\r\n", "\n")
print("Found old_fetch?", norm_old_fetch in norm_content)

if norm_bad_deep in norm_content and norm_old_fetch in norm_content:
    new_norm = norm_content.replace(norm_bad_deep, good_deep.replace("\r\n", "\n"))
    new_norm = new_norm.replace(norm_old_fetch, new_fetch.replace("\r\n", "\n"))
    if "\r\n" in content:
        final_content = new_norm.replace("\n", "\r\n")
    else:
        final_content = new_norm
    with open("backend/templates/index.html", "w", encoding="utf-8") as f:
        f.write(final_content)
    print("SUCCESS: Applied panel-deep fix and fetchSecurityPosture readiness synchronization!")
else:
    print("ERROR: Target strings not found.")

