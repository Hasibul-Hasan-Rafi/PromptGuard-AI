with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    text = f.read()

is_crlf = "\r\n" in text
nl = "\r\n" if is_crlf else "\n"

# Let's inspect where switchToPanel is or where the end of the script tag is
end_script_idx = text.rfind("</script>")
assert end_script_idx != -1, "No </script> tag found in index.html"

phase5_js = """
    // ═════════════════════════════════════════════════════════════════════════════
    // PHASE 5: ADVANCED SOC, INCIDENTS, CORRELATION, AUDIT & RELEASE JAVASCRIPT
    // ═════════════════════════════════════════════════════════════════════════════

    // ── 1. SOC Advanced Operational Metrics & Analytics ──
    async function fetchSocAdvancedAnalytics() {
      try {
        const resp = await fetch("/api/soc/analytics");
        if (!resp.ok) return;
        const data = await resp.json();
        const perf = data.operational_performance || {};

        // MTTA
        const elMtta = document.getElementById("soc-metric-mtta");
        const elMttaDenom = document.getElementById("soc-metric-mtta-denom");
        if (elMtta && perf.mtta) {
          elMtta.textContent = perf.mtta.value_display || "--";
          if (elMttaDenom) {
            elMttaDenom.textContent = "Denominator: " + (perf.mtta.denominator || 0) + " acknowledged";
          }
        }

        // MTTR
        const elMttr = document.getElementById("soc-metric-mttr");
        const elMttrDenom = document.getElementById("soc-metric-mttr-denom");
        if (elMttr && perf.mttr) {
          elMttr.textContent = perf.mttr.value_display || "--";
          if (elMttrDenom) {
            elMttrDenom.textContent = "Denominator: " + (perf.mttr.denominator || 0) + " resolved";
          }
        }

        // Queue Age
        const elQueueAge = document.getElementById("soc-metric-queue-age");
        const elQueueAgeDetail = document.getElementById("soc-metric-queue-age-detail");
        if (elQueueAge && perf.review_queue_age) {
          elQueueAge.textContent = perf.review_queue_age.value_display || "--";
          if (elQueueAgeDetail) {
            elQueueAgeDetail.textContent = (perf.review_queue_age.pending_count || 0) + " pending review items";
          }
        }
      } catch (_) {}
    }

    // ── 2. Correlated Threat Clusters ──
    async function fetchSocCorrelation() {
      const emptyDiv = document.getElementById("soc-clusters-empty");
      const wrapper = document.getElementById("soc-clusters-table-wrapper");
      const tbody = document.getElementById("soc-clusters-table-body");
      if (!tbody) return;

      try {
        const resp = await fetch("/api/soc/correlation");
        if (!resp.ok) return;
        const data = await resp.json();
        const clusters = data.clusters || [];

        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

        if (!clusters.length) {
          if (emptyDiv) emptyDiv.hidden = false;
          if (wrapper) wrapper.hidden = true;
          return;
        }

        if (emptyDiv) emptyDiv.hidden = true;
        if (wrapper) wrapper.hidden = false;

        clusters.forEach(function (cls) {
          const tr = document.createElement("tr");

          const tdId = document.createElement("td");
          const strongId = document.createElement("strong");
          strongId.textContent = cls.cluster_id;
          tdId.appendChild(strongId);
          tr.appendChild(tdId);

          const tdSess = document.createElement("td");
          tdSess.textContent = cls.session_id;
          tr.appendChild(tdSess);

          const tdSev = document.createElement("td");
          const spSev = document.createElement("span");
          spSev.style.fontWeight = "bold";
          spSev.style.textTransform = "uppercase";
          spSev.style.color = cls.severity === "critical" ? "#ef4444" : cls.severity === "high" ? "#f97316" : "#eab308";
          spSev.textContent = cls.severity;
          tdSev.appendChild(spSev);
          tr.appendChild(tdSev);

          const tdSignals = document.createElement("td");
          tdSignals.textContent = (cls.signals_detected || []).join(", ");
          tr.appendChild(tdSignals);

          const tdEv = document.createElement("td");
          tdEv.textContent = (cls.event_ids || []).length + " events";
          tr.appendChild(tdEv);

          const tdRec = document.createElement("td");
          tdRec.textContent = cls.recommended_action || "MONITOR";
          tr.appendChild(tdRec);

          const tdInc = document.createElement("td");
          tdInc.textContent = cls.incident_id || "None";
          tr.appendChild(tdInc);

          tbody.appendChild(tr);
        });
      } catch (_) {}
    }

    // ── 3. Cryptographic Audit Trail ──
    async function fetchSocAudit() {
      const emptyDiv = document.getElementById("soc-audit-empty");
      const wrapper = document.getElementById("soc-audit-table-wrapper");
      const tbody = document.getElementById("soc-audit-table-body");
      if (!tbody) return;

      try {
        const resp = await fetch("/api/soc/audit?limit=25");
        if (!resp.ok) return;
        const data = await resp.json();
        const entries = data.audit_entries || [];

        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

        if (!entries.length) {
          if (emptyDiv) emptyDiv.hidden = false;
          if (wrapper) wrapper.hidden = true;
          return;
        }

        if (emptyDiv) emptyDiv.hidden = true;
        if (wrapper) wrapper.hidden = false;

        entries.forEach(function (e) {
          const tr = document.createElement("tr");

          const tdSeq = document.createElement("td");
          tdSeq.textContent = String(e.sequence_num);
          tr.appendChild(tdSeq);

          const tdTs = document.createElement("td");
          tdTs.textContent = e.timestamp ? e.timestamp.slice(0, 19).replace("T", " ") : "--";
          tr.appendChild(tdTs);

          const tdActor = document.createElement("td");
          tdActor.textContent = e.actor;
          tr.appendChild(tdActor);

          const tdAct = document.createElement("td");
          const strongAct = document.createElement("strong");
          strongAct.textContent = e.action;
          tdAct.appendChild(strongAct);
          tr.appendChild(tdAct);

          const tdEnt = document.createElement("td");
          tdEnt.textContent = e.entity_type + " (" + e.entity_id + ")";
          tr.appendChild(tdEnt);

          const tdTrans = document.createElement("td");
          tdTrans.textContent = (e.state_before || "--") + " \u2192 " + (e.state_after || "--");
          tr.appendChild(tdTrans);

          const tdReason = document.createElement("td");
          tdReason.textContent = e.reason || "--";
          tr.appendChild(tdReason);

          const tdHash = document.createElement("td");
          const codeEl = document.createElement("code");
          codeEl.style.fontSize = "0.7rem";
          codeEl.textContent = (e.record_hash ? e.record_hash.slice(0, 12) : "------") + "...";
          tdHash.appendChild(codeEl);
          tr.appendChild(tdHash);

          tbody.appendChild(tr);
        });
      } catch (_) {}
    }

    async function verifySocAudit() {
      const badge = document.getElementById("audit-verification-badge");
      if (badge) {
        badge.textContent = "Verifying cryptographic chain...";
        badge.style.background = "rgba(56, 189, 248, 0.15)";
        badge.style.color = "#38bdf8";
      }

      try {
        const resp = await fetch("/api/soc/audit/verify");
        const data = await resp.json();
        if (badge) {
          if (resp.ok && data.chain_valid) {
            badge.textContent = "\u2713 Chain Valid (" + (data.details || "Intact") + ")";
            badge.style.background = "rgba(34, 197, 94, 0.15)";
            badge.style.color = "#22c55e";
          } else {
            badge.textContent = "\u26A0 Tampering / Gap at Seq " + (data.broken_sequence || "?");
            badge.style.background = "rgba(239, 68, 68, 0.15)";
            badge.style.color = "#ef4444";
          }
        }
      } catch (err) {
        if (badge) {
          badge.textContent = "Verification Failed: " + err.message;
          badge.style.background = "rgba(239, 68, 68, 0.15)";
          badge.style.color = "#ef4444";
        }
      }
    }

    // ── 4. Incident Response Quarantine Release & Reviews ──
    const btnIrReqRelease = document.getElementById("btn-ir-action-req-release");
    if (btnIrReqRelease) {
      btnIrReqRelease.addEventListener("click", async function () {
        if (!selectedIrItem) return;
        const reason = window.prompt("Enter justification reason for requesting quarantine release:");
        if (!reason || !reason.trim()) {
          alert("Release request was cancelled: a non-empty reason is mandatory.");
          return;
        }
        try {
          const resp = await fetch("/api/ir/queue/" + encodeURIComponent(selectedIrItem.item_id) + "/release", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action: "request", reason: reason.trim(), actor: "soc_analyst" })
          });
          const data = await resp.json();
          if (resp.ok) {
            alert("Quarantine release requested successfully.");
            inspectIrItem(selectedIrItem.item_id);
            fetchIrQueue(currentIrOffset, currentIrLimit);
            fetchIrSummary();
            fetchSocAudit();
          } else {
            alert("Release request error: " + (data.error || "Failed"));
          }
        } catch (err) {
          alert("Network error: " + err.message);
        }
      });
    }

    const btnIrAppRelease = document.getElementById("btn-ir-action-app-release");
    if (btnIrAppRelease) {
      btnIrAppRelease.addEventListener("click", async function () {
        if (!selectedIrItem) return;
        const reason = window.prompt("Enter documented justification for APPROVING quarantine release:");
        if (!reason || !reason.trim()) {
          alert("Release approval was cancelled: a documented reason is mandatory.");
          return;
        }
        try {
          const resp = await fetch("/api/ir/queue/" + encodeURIComponent(selectedIrItem.item_id) + "/release", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ action: "approve", reason: reason.trim(), actor: "senior_sec_analyst" })
          });
          const data = await resp.json();
          if (resp.ok) {
            alert("Quarantine release APPROVED successfully.");
            inspectIrItem(selectedIrItem.item_id);
            fetchIrQueue(currentIrOffset, currentIrLimit);
            fetchIrSummary();
            fetchSocAudit();
          } else {
            alert("Release approval error: " + (data.error || "Failed"));
          }
        } catch (err) {
          alert("Network error: " + err.message);
        }
      });
    }

    const btnIrConfMal = document.getElementById("btn-ir-action-confirm-malicious");
    if (btnIrConfMal) {
      btnIrConfMal.addEventListener("click", function () {
        executeIrTransition("BLOCKED", "CONFIRM_MALICIOUS");
      });
    }

    const btnIrMarkFp = document.getElementById("btn-ir-action-mark-fp");
    if (btnIrMarkFp) {
      btnIrMarkFp.addEventListener("click", function () {
        executeIrTransition("APPROVED", "MARK_FALSE_POSITIVE");
      });
    }

    const btnIrEscalate = document.getElementById("btn-ir-action-escalate");
    if (btnIrEscalate) {
      btnIrEscalate.addEventListener("click", function () {
        executeIrTransition("UNDER_REVIEW", "ESCALATE");
      });
    }

    // ── 5. Security Incidents Lifecycle Management ──
    let selectedIncident = null;

    async function fetchSecurityIncidents() {
      const emptyDiv = document.getElementById("inc-table-empty");
      const wrapper = document.getElementById("inc-table-wrapper");
      const tbody = document.getElementById("inc-table-body");
      if (!tbody) return;

      try {
        const resp = await fetch("/api/soc/incidents?limit=50");
        if (!resp.ok) return;
        const data = await resp.json();
        const incidents = data.incidents || [];

        while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

        if (!incidents.length) {
          if (emptyDiv) emptyDiv.hidden = false;
          if (wrapper) wrapper.hidden = true;
          return;
        }

        if (emptyDiv) emptyDiv.hidden = true;
        if (wrapper) wrapper.hidden = false;

        incidents.forEach(function (inc) {
          const tr = document.createElement("tr");

          const tdId = document.createElement("td");
          const strongId = document.createElement("strong");
          strongId.textContent = inc.incident_id;
          tdId.appendChild(strongId);
          tr.appendChild(tdId);

          const tdTitle = document.createElement("td");
          tdTitle.textContent = inc.title;
          tr.appendChild(tdTitle);

          const tdSev = document.createElement("td");
          const spSev = document.createElement("span");
          spSev.style.fontWeight = "bold";
          spSev.style.textTransform = "uppercase";
          spSev.style.color = inc.severity === "critical" ? "#ef4444" : inc.severity === "high" ? "#f97316" : "#eab308";
          spSev.textContent = inc.severity;
          tdSev.appendChild(spSev);
          tr.appendChild(tdSev);

          const tdSt = document.createElement("td");
          const spSt = document.createElement("span");
          spSt.style.padding = ".2rem .45rem";
          spSt.style.borderRadius = "var(--radius-sm)";
          spSt.style.fontSize = ".75rem";
          spSt.style.fontWeight = "600";
          spSt.textContent = inc.status;
          tdSt.appendChild(spSt);
          tr.appendChild(tdSt);

          const tdUp = document.createElement("td");
          tdUp.textContent = inc.updated_at ? inc.updated_at.slice(0, 19).replace("T", " ") : "--";
          tr.appendChild(tdUp);

          const tdAct = document.createElement("td");
          const btnView = document.createElement("button");
          btnView.className = "btn-sm";
          btnView.type = "button";
          btnView.textContent = "Inspect";
          btnView.addEventListener("click", function () {
            inspectSecurityIncident(inc.incident_id);
          });
          tdAct.appendChild(btnView);
          tr.appendChild(tdAct);

          tbody.appendChild(tr);
        });
      } catch (_) {}
    }

    async function fetchIncidentSummary() {
      try {
        const resp = await fetch("/api/soc/incidents/summary");
        if (!resp.ok) return;
        const summary = await resp.json();

        const setNum = (id, val) => {
          const el = document.getElementById(id);
          if (el) el.textContent = String(val || 0);
        };
        setNum("inc-metric-new", summary.NEW);
        setNum("inc-metric-triaged", summary.TRIAGED);
        setNum("inc-metric-investigating", summary.INVESTIGATING);
        setNum("inc-metric-contained", summary.CONTAINED);
        setNum("inc-metric-resolved", summary.RESOLVED);
        setNum("inc-metric-closed", summary.CLOSED);
        setNum("inc-metric-reopened", summary.REOPENED);
      } catch (_) {}
    }

    async function inspectSecurityIncident(incidentId) {
      const emptyDiv = document.getElementById("inc-detail-empty");
      const contentDiv = document.getElementById("inc-detail-content");
      if (!contentDiv) return;

      try {
        const resp = await fetch("/api/soc/incidents/" + encodeURIComponent(incidentId));
        if (!resp.ok) return;
        const data = await resp.json();
        const inc = data.incident;
        selectedIncident = inc;

        if (emptyDiv) emptyDiv.hidden = true;
        contentDiv.hidden = false;

        const setTxt = (id, txt) => {
          const el = document.getElementById(id);
          if (el) el.textContent = txt !== null && txt !== undefined ? String(txt) : "--";
        };

        setTxt("inc-detail-title", inc.title);
        setTxt("inc-detail-badge", inc.status);
        setTxt("inc-detail-severity", inc.severity);
        setTxt("inc-detail-summary", inc.summary);
        setTxt("inc-detail-analyst", inc.assigned_analyst || "Unassigned");
        setTxt("inc-detail-family", inc.attack_family || "general");
        setTxt("inc-detail-created", inc.created_at ? inc.created_at.slice(0, 19).replace("T", " ") : "--");
        setTxt("inc-detail-updated", inc.updated_at ? inc.updated_at.slice(0, 19).replace("T", " ") : "--");

        // History
        const histDiv = document.getElementById("inc-detail-history");
        if (histDiv) {
          while (histDiv.firstChild) histDiv.removeChild(histDiv.firstChild);
          const history = inc.status_history || [];
          if (!history.length) {
            histDiv.textContent = "No history transitions recorded.";
          } else {
            history.forEach(function (h) {
              const row = document.createElement("div");
              row.style.marginBottom = ".35rem";
              row.style.borderBottom = "1px solid var(--border-subtle)";
              row.style.paddingBottom = ".2rem";

              const tsSpan = document.createElement("span");
              tsSpan.style.color = "var(--text-dim)";
              tsSpan.textContent = "[" + (h.timestamp ? h.timestamp.slice(0, 19).replace("T", " ") : "--") + "] ";
              row.appendChild(tsSpan);

              const actSpan = document.createElement("strong");
              actSpan.textContent = (h.from_status || "START") + " \u2192 " + h.to_status;
              row.appendChild(actSpan);

              const bySpan = document.createElement("span");
              bySpan.textContent = " by " + (h.actor || "analyst") + ": " + (h.reason || "--");
              row.appendChild(bySpan);

              histDiv.appendChild(row);
            });
          }
        }
      } catch (_) {}
    }

    async function executeIncidentTransition(targetStatus) {
      if (!selectedIncident) return;
      const statusDiv = document.getElementById("inc-action-status");

      let reason = "";
      if (targetStatus === "RESOLVED") {
        reason = window.prompt("Document resolution justification reason (required):");
        if (!reason || !reason.trim()) {
          alert("Resolution cancelled: documented reason is required.");
          return;
        }
      } else if (targetStatus === "REOPENED") {
        reason = window.prompt("Document reason for reopening this incident (required):");
        if (!reason || !reason.trim()) {
          alert("Reopening cancelled: documented reason is required.");
          return;
        }
      } else {
        reason = window.prompt("Optional transition note / reason:") || "";
      }

      if (statusDiv) {
        statusDiv.hidden = false;
        statusDiv.style.background = "rgba(56, 189, 248, 0.12)";
        statusDiv.style.color = "#7dd3fc";
        statusDiv.textContent = "Transitioning incident to " + targetStatus + "...";
      }

      try {
        const resp = await fetch("/api/soc/incidents/" + encodeURIComponent(selectedIncident.incident_id) + "/transition", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ status: targetStatus, reason: reason.trim(), actor: "soc_analyst" })
        });
        const data = await resp.json();
        if (resp.ok) {
          if (statusDiv) {
            statusDiv.style.background = "rgba(34, 197, 94, 0.12)";
            statusDiv.style.color = "#86efac";
            statusDiv.textContent = "Transitioned to " + targetStatus + " successfully.";
          }
          inspectSecurityIncident(selectedIncident.incident_id);
          fetchSecurityIncidents();
          fetchIncidentSummary();
          fetchSocAdvancedAnalytics();
          fetchSocAudit();
        } else {
          if (statusDiv) {
            statusDiv.style.background = "rgba(239, 68, 68, 0.12)";
            statusDiv.style.color = "#fca5a5";
            statusDiv.textContent = "Transition error: " + (data.error || "Failed");
          }
        }
      } catch (err) {
        if (statusDiv) {
          statusDiv.style.background = "rgba(239, 68, 68, 0.12)";
          statusDiv.style.color = "#fca5a5";
          statusDiv.textContent = "Network error: " + err.message;
        }
      }
    }

    // Connect Incident Transition buttons
    const btnIncTriaged = document.getElementById("btn-inc-to-triaged");
    if (btnIncTriaged) btnIncTriaged.addEventListener("click", () => executeIncidentTransition("TRIAGED"));

    const btnIncInvestigating = document.getElementById("btn-inc-to-investigating");
    if (btnIncInvestigating) btnIncInvestigating.addEventListener("click", () => executeIncidentTransition("INVESTIGATING"));

    const btnIncContained = document.getElementById("btn-inc-to-contained");
    if (btnIncContained) btnIncContained.addEventListener("click", () => executeIncidentTransition("CONTAINED"));

    const btnIncResolved = document.getElementById("btn-inc-to-resolved");
    if (btnIncResolved) btnIncResolved.addEventListener("click", () => executeIncidentTransition("RESOLVED"));

    const btnIncClosed = document.getElementById("btn-inc-to-closed");
    if (btnIncClosed) btnIncClosed.addEventListener("click", () => executeIncidentTransition("CLOSED"));

    const btnIncReopened = document.getElementById("btn-inc-to-reopened");
    if (btnIncReopened) btnIncReopened.addEventListener("click", () => executeIncidentTransition("REOPENED"));

    const btnRefreshIncidents = document.getElementById("btn-ir-refresh-incidents");
    if (btnRefreshIncidents) btnRefreshIncidents.addEventListener("click", () => {
      fetchSecurityIncidents();
      fetchIncidentSummary();
    });

    const btnRefreshSocMetrics = document.getElementById("btn-refresh-soc-metrics");
    if (btnRefreshSocMetrics) btnRefreshSocMetrics.addEventListener("click", fetchSocAdvancedAnalytics);

    const btnRefreshClusters = document.getElementById("btn-refresh-clusters");
    if (btnRefreshClusters) btnRefreshClusters.addEventListener("click", fetchSocCorrelation);

    const btnRefreshAudit = document.getElementById("btn-refresh-audit");
    if (btnRefreshAudit) btnRefreshAudit.addEventListener("click", fetchSocAudit);

    const btnVerifyAudit = document.getElementById("btn-verify-audit");
    if (btnVerifyAudit) btnVerifyAudit.addEventListener("click", verifySocAudit);

    // Initial triggers on panel activation
    window.addEventListener("DOMContentLoaded", function () {
      fetchSocAdvancedAnalytics();
      fetchSocCorrelation();
      fetchSocAudit();
      fetchSecurityIncidents();
      fetchIncidentSummary();
    });
"""

if is_crlf:
    phase5_js = phase5_js.replace("\n", "\r\n")

new_text = text[:end_script_idx] + phase5_js + text[end_script_idx:]

with open("backend/templates/index.html", "w", encoding="utf-8") as f:
    f.write(new_text)

print("Phase 5 JavaScript wired successfully in backend/templates/index.html")

