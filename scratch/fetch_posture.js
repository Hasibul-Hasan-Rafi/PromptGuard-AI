function fetchSecurityPosture() {
      const overallBadge = document.getElementById("posture-overall-badge");
      const overallText = document.getElementById("posture-overall-text");
      const indRules = document.getElementById("posture-ind-rules");
      const valRules = document.getElementById("posture-val-rules");
      const indModel = document.getElementById("posture-ind-model");
      const valModel = document.getElementById("posture-val-model");
      const indRate = document.getElementById("posture-ind-ratelimit");
      const valRate = document.getElementById("posture-val-ratelimit");
      const indEvents = document.getElementById("posture-ind-events");
      const valEvents = document.getElementById("posture-val-events");
      const indForwarding = document.getElementById("posture-ind-forwarding");
      const valForwarding = document.getElementById("posture-val-forwarding");

      const safetyNeedle = document.getElementById("safety-gauge-needle-group");
      const safetyScoreVal = document.getElementById("safety-gauge-score-val");
      const safetyTierBadge = document.getElementById("safety-gauge-tier-badge");
      const safetyNote = document.getElementById("safety-gauge-note");

      try {
        const resp = await fetch("/ready");
        const data = await resp.json();

        if (resp.ok && data.status === "ready") {
          if (overallBadge) overallBadge.className = "posture-overall-badge";
          if (overallText) overallText.textContent = "SYSTEM OPERATIONAL (FAIL-CLOSED RULES ACTIVE)";
        } else {
          if (overallBadge) overallBadge.className = "posture-overall-badge degraded";
          if (overallText) overallText.textContent = "SYSTEM DEGRADED (CHECK COMPONENT READINESS)";
        }

        const comp = data.components || {};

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
        if (indRate) {
          indRate.className = "posture-indicator " + (rlReachable ? "ready" : "danger");
        }

        // Event store
        const evReady = comp.event_store && comp.event_store.status === "ready";
        if (valEvents) {
          const evCap = (comp.event_store && comp.event_store.capacity) || 1000;
          const evStored = (comp.event_store && comp.event_store.stored_events) || 0;
          valEvents.textContent = "Privacy-Safe Ring Buffer (" + evStored + " / " + evCap + " events)";
        }
        if (indEvents) indEvents.className = "posture-indicator " + (evReady ? "ready" : "danger");

        // Downstream forwarding
        if (valForwarding) valForwarding.textContent = "PROHIBITED (Local Evaluation Only)";
        if (indForwarding) indForwarding.className = "posture-indicator neutral";

        // Measure System Safety Score truthfully from defensive readiness:
        var safetyScore = 0;
        if (comp.rules && comp.rules.status === "ready") safetyScore += 35;
        if (rlReachable) safetyScore += 25;
        if (evReady) safetyScore += 25;
        if (resp.ok && (data.status === "ready" || data.status === "degraded")) safetyScore += 15;

        if (safetyNeedle) {
          var safetyAngle = -90 + (safetyScore / 100) * 180;
          safetyNeedle.setAttribute("transform", "rotate(" + safetyAngle + " 140 140)");
        }
        if (safetyScoreVal) {
          safetyScoreVal.textContent = String(safetyScore);
        }
        if (safetyTierBadge) {
          if (safetyScore === 100) {
            safetyTierBadge.textContent = "DEFENSES OPERATIONAL (100%)";
            safetyTierBadge.className = "gauge-tier-badge tier-low";
            safetyTie