with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    text = f.read()

is_crlf = "\r\n" in text
nl = "\r\n" if is_crlf else "\n"

# 1. Update panel-soc: add Operational Metrics, Correlation Clusters, and Audit Trail before </section> of panel-soc
soc_anchor = """            <div class="table-pagination" id="threat-pagination" hidden>
              <span id="threat-page-info">Showing 0 events</span>
              <div class="pagination-controls">
                <button class="btn-sm" id="btn-threat-prev" type="button" disabled>Previous</button>
                <button class="btn-sm" id="btn-threat-next" type="button" disabled>Next</button>
              </div>
            </div>
          </div>
        </section>"""
if is_crlf:
    soc_anchor = soc_anchor.replace("\n", "\r\n")

soc_addition = """
          <!-- Phase 5: Advanced SOC Operational Performance Metrics Card -->
          <div class="card" id="soc-advanced-metrics-card" style="margin-top: 1rem;">
            <div class="table-toolbar">
              <div>
                <p class="section-kicker">Operational Performance</p>
                <h3 class="card-heading">SOC Efficiency &amp; Response Metrics</h3>
                <p class="card-copy">Calculated from persistent incident lifecycle and review queue timestamps with honest denominators.</p>
              </div>
              <div class="table-actions">
                <button class="btn-sm" id="btn-refresh-soc-metrics" type="button">Refresh Metrics</button>
              </div>
            </div>
            <div class="soc-metrics-grid" style="grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: .75rem; margin-top: .75rem;">
              <div class="metric-card" style="padding: .75rem; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);">
                <span class="metric-label" style="display: block; font-size: .75rem; color: var(--text-dim);">Mean Time to Acknowledge (MTTA)</span>
                <span class="metric-num" id="soc-metric-mtta" style="font-size: 1.4rem; color: var(--cyan-text);">--</span>
                <span id="soc-metric-mtta-denom" style="display: block; font-size: .7rem; color: var(--text-dim); margin-top: .2rem;">Denominator: 0 acknowledged</span>
                <span style="display: block; font-size: .65rem; color: var(--text-dim); font-family: monospace;">sum(ack_ts - created) / count</span>
              </div>
              <div class="metric-card" style="padding: .75rem; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);">
                <span class="metric-label" style="display: block; font-size: .75rem; color: var(--text-dim);">Mean Time to Resolve (MTTR)</span>
                <span class="metric-num" id="soc-metric-mttr" style="font-size: 1.4rem; color: #34d399;">--</span>
                <span id="soc-metric-mttr-denom" style="display: block; font-size: .7rem; color: var(--text-dim); margin-top: .2rem;">Denominator: 0 resolved</span>
                <span style="display: block; font-size: .65rem; color: var(--text-dim); font-family: monospace;">sum(closed_ts - created) / count</span>
              </div>
              <div class="metric-card" style="padding: .75rem; border: 1px solid var(--border-subtle); border-radius: var(--radius-sm);">
                <span class="metric-label" style="display: block; font-size: .75rem; color: var(--text-dim);">Quarantine Review Queue Age</span>
                <span class="metric-num" id="soc-metric-queue-age" style="font-size: 1.4rem; color: var(--amber);">--</span>
                <span id="soc-metric-queue-age-detail" style="display: block; font-size: .7rem; color: var(--text-dim); margin-top: .2rem;">0 pending items</span>
                <span style="display: block; font-size: .65rem; color: var(--text-dim); font-family: monospace;">avg &amp; max hours in queue</span>
              </div>
            </div>
          </div>

          <!-- Phase 5: Correlated Threat Clusters Card -->
          <div class="card" id="soc-correlation-card" style="margin-top: 1rem;">
            <div class="table-toolbar">
              <div>
                <p class="section-kicker">Multi-Vector Correlation</p>
                <h3 class="card-heading">Security Event Correlation Clusters</h3>
                <p class="card-copy">Deterministic correlation over 15-minute sliding session windows detecting repeated attacks, escalation, and convergence.</p>
              </div>
              <div class="table-actions">
                <button class="btn-sm" id="btn-refresh-clusters" type="button">Refresh Clusters</button>
              </div>
            </div>
            <div class="quiet-state" id="soc-clusters-empty">
              <strong>No correlated threat clusters active</strong>
              <span>Clusters appear when multiple malicious events occur in the same session window.</span>
            </div>
            <div class="table-wrapper" id="soc-clusters-table-wrapper" hidden>
              <table class="threat-table" aria-label="Correlated Threat Clusters">
                <thead>
                  <tr>
                    <th scope="col">Cluster ID</th>
                    <th scope="col">Session Anchor</th>
                    <th scope="col">Severity</th>
                    <th scope="col">Signals Detected</th>
                    <th scope="col">Events</th>
                    <th scope="col">Recommended Action</th>
                    <th scope="col">Linked Incident</th>
                  </tr>
                </thead>
                <tbody id="soc-clusters-table-body"></tbody>
              </table>
            </div>
          </div>

          <!-- Phase 5: Cryptographic Audit Trail Card -->
          <div class="card" id="soc-audit-card" style="margin-top: 1rem;">
            <div class="table-toolbar">
              <div>
                <p class="section-kicker">Cryptographic Evidence Integrity</p>
                <h3 class="card-heading">Security Audit Trail &amp; Hash Chain</h3>
                <p class="card-copy">Append-only operational action log with SHA-256 hash chaining linking each event to its predecessor.</p>
              </div>
              <div class="table-actions" style="display: flex; gap: .5rem; align-items: center; flex-wrap: wrap;">
                <span id="audit-verification-badge" style="padding: .25rem .6rem; border-radius: var(--radius-sm); font-size: .75rem; background: rgba(148, 163, 184, 0.15); color: var(--text-dim);">Status: Not Verified</span>
                <button class="btn-sm" id="btn-verify-audit" type="button" style="border-color: #38bdf8; color: #38bdf8; font-weight: 600;">Verify Chain Integrity</button>
                <button class="btn-sm" id="btn-refresh-audit" type="button">Refresh Log</button>
              </div>
            </div>
            <div class="privacy-banner" style="margin-bottom: .6rem; font-size: .75rem;">
              <strong>Integrity Model Notice:</strong> Software hash-chaining detects sequence gaps, dropped records, and application alterations. Does not claim hardware WORM storage or protection against privileged database administrators.
            </div>
            <div class="quiet-state" id="soc-audit-empty">
              <strong>No audit records logged yet</strong>
              <span>Security actions (incident transitions, quarantine releases, analyst decisions) are automatically recorded.</span>
            </div>
            <div class="table-wrapper" id="soc-audit-table-wrapper" hidden>
              <table class="threat-table" aria-label="Audit Trail Log">
                <thead>
                  <tr>
                    <th scope="col">Seq #</th>
                    <th scope="col">Timestamp (UTC)</th>
                    <th scope="col">Actor</th>
                    <th scope="col">Action</th>
                    <th scope="col">Entity</th>
                    <th scope="col">Transition</th>
                    <th scope="col">Reason</th>
                    <th scope="col">Digest Link</th>
                  </tr>
                </thead>
                <tbody id="soc-audit-table-body"></tbody>
              </table>
            </div>
          </div>
        </section>"""
if is_crlf:
    soc_addition = soc_addition.replace("\n", "\r\n")

soc_replacement = soc_anchor.replace("        </section>", soc_addition)
assert soc_anchor in text, "soc_anchor not found in index.html"
text = text.replace(soc_anchor, soc_replacement, 1)

# 2. Update panel-ir: Add Decision and Release action buttons to quarantine detail card
ir_buttons_target = """                    <!-- Decision Action Buttons -->
                    <div style="display: flex; gap: .4rem; flex-wrap: wrap; margin-top: .4rem;">
                      <button class="btn-sm" id="btn-ir-action-claim" type="button" style="border-color: var(--cyan); color: var(--cyan-text);">Claim (Under Review)</button>
                      <button class="btn-sm" id="btn-ir-action-approve" type="button" style="border-color: #34d399; color: #34d399;">Approve Incident</button>
                      <button class="btn-sm" id="btn-ir-action-reject" type="button" style="border-color: #f87171; color: #f87171;">Reject Incident</button>
                      <button class="btn-sm" id="btn-ir-action-close" type="button" style="border-color: var(--border-subtle); color: var(--text-dim);">Close Incident</button>
                    </div>"""
if is_crlf:
    ir_buttons_target = ir_buttons_target.replace("\n", "\r\n")

ir_buttons_replacement = ir_buttons_target + (
"""

                    <!-- Phase 5: Analyst Decisions & Quarantine Release Controls -->
                    <div style="display: flex; gap: .4rem; flex-wrap: wrap; margin-top: .5rem; border-top: 1px solid var(--border-subtle); padding-top: .5rem;">
                      <button class="btn-sm" id="btn-ir-action-confirm-malicious" type="button" style="border-color: #ef4444; color: #ef4444;">Confirm Malicious</button>
                      <button class="btn-sm" id="btn-ir-action-mark-fp" type="button" style="border-color: #10b981; color: #10b981;">Mark False Positive</button>
                      <button class="btn-sm" id="btn-ir-action-escalate" type="button" style="border-color: #f59e0b; color: #f59e0b;">Escalate to Incident</button>
                      <button class="btn-sm" id="btn-ir-action-req-release" type="button" style="border-color: var(--cyan); color: var(--cyan-text);">Request Release</button>
                      <button class="btn-sm" id="btn-ir-action-app-release" type="button" style="border-color: #22c55e; color: #22c55e; font-weight: 600;">Approve Release</button>
                    </div>"""
).replace("\n", "\r\n" if is_crlf else "\n")

assert ir_buttons_target in text, "ir_buttons_target not found in index.html"
text = text.replace(ir_buttons_target, ir_buttons_replacement, 1)

# 3. Add Incident Lifecycle Management Workspace Card to panel-ir right before <!-- Manual Enqueue Modal Dialog -->
ir_modal_target = """          <!-- Manual Enqueue Modal Dialog -->"""
if is_crlf:
    ir_modal_target = ir_modal_target.replace("\n", "\r\n")

incidents_workspace_addition = (
"""          <!-- Phase 5: Security Incidents Lifecycle Management Workspace -->
          <div class="card" id="ir-incidents-workspace-card" style="margin-top: 1.5rem;">
            <div class="table-toolbar">
              <div>
                <p class="section-kicker">Security Incident Management</p>
                <h3 class="card-heading">Incident Lifecycle &amp; Case Workflow</h3>
                <p class="card-copy">Full incident lifecycle tracking across states: NEW &rarr; TRIAGED &rarr; INVESTIGATING &rarr; CONTAINED &rarr; RESOLVED &rarr; CLOSED / REOPENED.</p>
              </div>
              <div class="table-actions" style="display: flex; gap: .5rem; align-items: center; flex-wrap: wrap;">
                <button class="btn-sm" id="btn-ir-refresh-incidents" type="button">Refresh Incidents</button>
                <button class="btn-sm" id="btn-ir-open-create-incident" type="button" style="border-color: #38bdf8; color: #38bdf8;">+ Create Incident</button>
              </div>
            </div>

            <!-- Incidents Status Summary Strip -->
            <div class="soc-metrics-grid" style="grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: .5rem; margin: .75rem 0;">
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-new" style="font-size: 1.2rem; color: #38bdf8;">0</span>
                <span class="metric-label" style="font-size: .7rem;">New</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-triaged" style="font-size: 1.2rem; color: #a855f7;">0</span>
                <span class="metric-label" style="font-size: .7rem;">Triaged</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-investigating" style="font-size: 1.2rem; color: var(--cyan);">0</span>
                <span class="metric-label" style="font-size: .7rem;">Investigating</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-contained" style="font-size: 1.2rem; color: var(--amber);">0</span>
                <span class="metric-label" style="font-size: .7rem;">Contained</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-resolved" style="font-size: 1.2rem; color: #34d399;">0</span>
                <span class="metric-label" style="font-size: .7rem;">Resolved</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-closed" style="font-size: 1.2rem; color: var(--text-dim);">0</span>
                <span class="metric-label" style="font-size: .7rem;">Closed</span>
              </div>
              <div class="metric-card" style="padding: .5rem; text-align: center;">
                <span class="metric-num" id="inc-metric-reopened" style="font-size: 1.2rem; color: #f43f5e;">0</span>
                <span class="metric-label" style="font-size: .7rem;">Reopened</span>
              </div>
            </div>

            <!-- Incidents Grid: Table on left, Inspector on right -->
            <div class="workspace-grid" style="grid-template-columns: 1fr 1fr; gap: 1rem; margin-top: .75rem;">
              <!-- Left: Incidents Table -->
              <div>
                <div class="quiet-state" id="inc-table-empty">
                  <strong>No security incidents created</strong>
                  <span>Incidents are generated automatically by the correlation engine or escalated by analysts.</span>
                </div>
                <div class="table-wrapper" id="inc-table-wrapper" hidden>
                  <table class="threat-table" aria-label="Security Incidents Table">
                    <thead>
                      <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Title</th>
                        <th scope="col">Severity</th>
                        <th scope="col">Status</th>
                        <th scope="col">Updated</th>
                        <th scope="col">Action</th>
                      </tr>
                    </thead>
                    <tbody id="inc-table-body"></tbody>
                  </table>
                </div>
              </div>

              <!-- Right: Incident Details & Timeline -->
              <div style="border-left: 1px solid var(--border-subtle); padding-left: 1rem;">
                <div class="quiet-state" id="inc-detail-empty">
                  <strong>No incident selected</strong>
                  <span>Select an incident from the table to view its timeline, assigned analyst, and manage transitions.</span>
                </div>
                <div id="inc-detail-content" hidden>
                  <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: .6rem;">
                    <div>
                      <h4 id="inc-detail-title" style="margin: 0 0 .25rem 0; font-size: 1rem;">--</h4>
                      <span id="inc-detail-badge" style="padding: .2rem .5rem; border-radius: var(--radius-sm); font-size: .75rem; font-weight: 600;">NEW</span>
                    </div>
                    <span id="inc-detail-severity" style="font-size: .8rem; font-weight: bold; text-transform: uppercase;">MEDIUM</span>
                  </div>
                  <p id="inc-detail-summary" style="font-size: .82rem; color: var(--text-secondary); margin-bottom: .75rem;">--</p>
                  
                  <div style="font-size: .78rem; display: grid; grid-template-columns: 1fr 1fr; gap: .4rem; margin-bottom: .75rem;">
                    <div><span style="color: var(--text-dim);">Assigned:</span> <strong id="inc-detail-analyst">Unassigned</strong></div>
                    <div><span style="color: var(--text-dim);">Family:</span> <strong id="inc-detail-family">--</strong></div>
                    <div><span style="color: var(--text-dim);">Created:</span> <span id="inc-detail-created">--</span></div>
                    <div><span style="color: var(--text-dim);">Updated:</span> <span id="inc-detail-updated">--</span></div>
                  </div>

                  <!-- Status History Timeline -->
                  <h5 style="margin: .75rem 0 .35rem 0; font-size: .85rem; color: var(--text-dim);">Status Transition History</h5>
                  <div id="inc-detail-history" style="max-height: 140px; overflow-y: auto; background: var(--surface-hover); border-radius: var(--radius-sm); padding: .5rem; font-size: .75rem;"></div>

                  <!-- Lifecycle Transition Controls -->
                  <h5 style="margin: .75rem 0 .35rem 0; font-size: .85rem; color: var(--text-dim);">Lifecycle Transition Controls</h5>
                  <div style="display: flex; gap: .35rem; flex-wrap: wrap;">
                    <button class="btn-sm" id="btn-inc-to-triaged" type="button" style="border-color: #a855f7; color: #a855f7;">Triage</button>
                    <button class="btn-sm" id="btn-inc-to-investigating" type="button" style="border-color: var(--cyan); color: var(--cyan-text);">Investigate</button>
                    <button class="btn-sm" id="btn-inc-to-contained" type="button" style="border-color: var(--amber); color: var(--amber);">Contain</button>
                    <button class="btn-sm" id="btn-inc-to-resolved" type="button" style="border-color: #34d399; color: #34d399;">Resolve...</button>
                    <button class="btn-sm" id="btn-inc-to-closed" type="button" style="border-color: var(--border-subtle); color: var(--text-dim);">Close</button>
                    <button class="btn-sm" id="btn-inc-to-reopened" type="button" style="border-color: #f43f5e; color: #f43f5e;">Reopen...</button>
                  </div>
                  <div id="inc-action-status" role="status" aria-live="polite" hidden style="margin-top: .5rem; padding: .35rem .6rem; border-radius: var(--radius-sm); font-size: .78rem;"></div>
                </div>
              </div>
            </div>
          </div>

          <!-- Manual Enqueue Modal Dialog -->"""
).replace("\n", "\r\n" if is_crlf else "\n")

assert ir_modal_target in text, "ir_modal_target not found in index.html"
text = text.replace(ir_modal_target, incidents_workspace_addition, 1)

with open("backend/templates/index.html", "w", encoding="utf-8") as f:
    f.write(text)

print("HTML sections for Phase 5 added successfully to backend/templates/index.html")
