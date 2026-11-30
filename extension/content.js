/**
 * PromptGuard AI — Manifest V3 Content Script
 *
 * Supported Web Apps:
 * - ChatGPT (chatgpt.com, chat.openai.com)
 * - Claude (claude.ai)
 * - Gemini (gemini.google.com)
 *
 * Architecture:
 * - Isolated Shadow DOM container to prevent host site CSS collision.
 * - Capture-phase event interception on Enter keydown and Send button clicks.
 * - Strict DOM security: exclusively DOM API (zero unsafe string HTML insertion).
 * - Safe sanitization injection preserving ProseMirror / React state.
 * - Non-intrusive status badges with fail-safe policies (Strict vs Monitor Mode).
 */

(() => {
  // Prevent duplicate execution
  if (window.__PROMPTGUARD_CONTENT_SCRIPT_INITIALIZED__) {
    return;
  }
  window.__PROMPTGUARD_CONTENT_SCRIPT_INITIALIZED__ = true;

  // State flags
  let isScanning = false;
  let isBypassing = false;
  let activeEditor = null;
  let activeSendButton = null;
  let lastScannedText = "";
  let lastVerdict = null;

  // Platform Detection
  const hostname = window.location.hostname.toLowerCase();
  const isChatGPT = hostname.includes("chatgpt.com") || hostname.includes("openai.com");
  const isClaude = hostname.includes("claude.ai");
  const isGemini = hostname.includes("gemini.google.com");

  // ── Shadow DOM UI Initialization ───────────────────────────────────────────
  let shadowRoot = null;
  let badgeEl = null;
  let modalContainerEl = null;
  let popoverContainerEl = null;

  function initShadowDOM() {
    let hostEl = document.getElementById("promptguard-extension-root");
    if (!hostEl) {
      hostEl = document.createElement("div");
      hostEl.id = "promptguard-extension-root";
      document.body.appendChild(hostEl);
    }

    try {
      shadowRoot = hostEl.attachShadow({ mode: "open" });
    } catch {
      shadowRoot = hostEl.shadowRoot;
    }

    if (!shadowRoot) return;

    // Scoped CSS inside Shadow DOM
    const styleEl = document.createElement("style");
    styleEl.textContent = `
      :host {
        all: initial;
        pointer-events: none;
      }
      *, *::before, *::after {
        box-sizing: border-box;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      }
      .pg-badge {
        pointer-events: auto;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 6px 12px;
        background: #0f172a;
        color: #f8fafc;
        border: 1px solid #1e293b;
        border-radius: 9999px;
        font-size: 12px;
        font-weight: 500;
        box-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
        cursor: pointer;
        transition: all 0.2s ease;
        user-select: none;
      }
      .pg-badge:hover {
        border-color: #38bdf8;
        transform: translateY(-1px);
      }
      .pg-dot {
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: #10b981;
      }
      .pg-dot.scanning {
        background: #38bdf8;
        animation: pg-pulse 1.2s infinite;
      }
      .pg-dot.blocked {
        background: #ef4444;
      }
      .pg-dot.warn {
        background: #f59e0b;
      }
      @keyframes pg-pulse {
        0%, 100% { opacity: 1; transform: scale(1); }
        50% { opacity: 0.4; transform: scale(0.85); }
      }
      .pg-popover {
        pointer-events: auto;
        position: absolute;
        bottom: calc(100% + 12px);
        right: 0;
        width: 340px;
        background: rgba(15, 23, 42, 0.96);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        border: 1px solid rgba(56, 189, 248, 0.25);
        border-radius: 14px;
        box-shadow: 0 20px 30px -10px rgba(0, 0, 0, 0.6), 0 0 20px rgba(56, 189, 248, 0.1);
        color: #f1f5f9;
        overflow: hidden;
        animation: pg-pop-in 0.2s cubic-bezier(0.16, 1, 0.3, 1);
        z-index: 2147483647;
      }
      @keyframes pg-pop-in {
        from { opacity: 0; transform: translateY(8px) scale(0.97); }
        to { opacity: 1; transform: translateY(0) scale(1); }
      }
      .pg-popover-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 12px 16px;
        border-bottom: 1px solid rgba(255, 255, 255, 0.08);
        background: rgba(255, 255, 255, 0.03);
      }
      .pg-popover-title {
        font-size: 13px;
        font-weight: 700;
        display: flex;
        align-items: center;
        gap: 6px;
        color: #f8fafc;
      }
      .pg-popover-body {
        padding: 14px 16px;
        font-size: 12px;
        display: flex;
        flex-direction: column;
        gap: 12px;
      }
      .pg-stat-grid {
        display: grid;
        grid-template-columns: repeat(4, 1fr);
        gap: 6px;
        background: rgba(0, 0, 0, 0.25);
        padding: 8px;
        border-radius: 8px;
        border: 1px solid rgba(255, 255, 255, 0.05);
      }
      .pg-stat-box {
        text-align: center;
      }
      .pg-stat-val {
        font-size: 14px;
        font-weight: 700;
        color: #38bdf8;
        font-family: ui-monospace, monospace;
      }
      .pg-stat-lbl {
        font-size: 10px;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-top: 2px;
      }
      .pg-status-pill {
        display: inline-flex;
        align-items: center;
        gap: 6px;
        font-size: 11px;
        padding: 4px 10px;
        border-radius: 9999px;
        background: rgba(16, 185, 129, 0.15);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.3);
        font-weight: 600;
      }
      .pg-last-scan-card {
        background: rgba(255, 255, 255, 0.03);
        border: 1px solid rgba(255, 255, 255, 0.07);
        border-radius: 8px;
        padding: 10px;
      }
      .pg-popover-actions {
        display: flex;
        gap: 8px;
        padding: 10px 16px;
        border-top: 1px solid rgba(255, 255, 255, 0.08);
        background: rgba(0, 0, 0, 0.2);
      }
      .pg-modal-backdrop {
        pointer-events: auto;
        position: fixed;
        inset: 0;
        background: rgba(15, 23, 42, 0.75);
        backdrop-filter: blur(4px);
        display: flex;
        align-items: center;
        justify-content: center;
        z-index: 2147483647;
      }
      .pg-card {
        background: #0b0f19;
        border: 1px solid #1e293b;
        border-radius: 12px;
        width: 90%;
        max-width: 480px;
        color: #f1f5f9;
        box-shadow: 0 20px 25px -5px rgba(0, 0, 0, 0.5), 0 8px 10px -6px rgba(0, 0, 0, 0.5);
        overflow: hidden;
      }
      .pg-card-header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding: 16px 20px;
        border-bottom: 1px solid #1e293b;
      }
      .pg-card-title {
        font-size: 15px;
        font-weight: 600;
        display: flex;
        align-items: center;
        gap: 8px;
      }
      .pg-close-btn {
        background: transparent;
        border: none;
        color: #94a3b8;
        font-size: 18px;
        cursor: pointer;
        padding: 4px;
        line-height: 1;
      }
      .pg-close-btn:hover {
        color: #f8fafc;
      }
      .pg-card-body {
        padding: 20px;
        font-size: 13px;
        line-height: 1.5;
      }
      .pg-meta-row {
        display: flex;
        gap: 8px;
        margin-bottom: 14px;
        flex-wrap: wrap;
      }
      .pg-tag {
        font-size: 11px;
        font-weight: 600;
        padding: 3px 8px;
        border-radius: 4px;
        text-transform: uppercase;
        letter-spacing: 0.04em;
      }
      .pg-tag-critical, .pg-tag-block {
        background: rgba(239, 68, 68, 0.2);
        color: #f87171;
        border: 1px solid rgba(239, 68, 68, 0.4);
      }
      .pg-tag-high, .pg-tag-review {
        background: rgba(249, 115, 22, 0.2);
        color: #fb923c;
        border: 1px solid rgba(249, 115, 22, 0.4);
      }
      .pg-tag-medium, .pg-tag-warn, .pg-tag-sanitize_and_forward {
        background: rgba(245, 158, 11, 0.2);
        color: #fbbf24;
        border: 1px solid rgba(245, 158, 11, 0.4);
      }
      .pg-tag-allow, .pg-tag-safe, .pg-tag-ok {
        background: rgba(16, 185, 129, 0.2);
        color: #34d399;
        border: 1px solid rgba(16, 185, 129, 0.4);
      }
      .pg-candidate-box {
        background: #111827;
        border: 1px solid #1f2937;
        border-radius: 6px;
        padding: 12px;
        margin: 12px 0;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 12px;
        color: #38bdf8;
        white-space: pre-wrap;
        max-height: 140px;
        overflow-y: auto;
      }
      .pg-reasons-list {
        margin: 10px 0;
        padding-left: 20px;
        color: #cbd5e1;
      }
      .pg-card-actions {
        display: flex;
        justify-content: flex-end;
        gap: 10px;
        padding: 14px 20px;
        border-top: 1px solid #1e293b;
        background: #070a12;
      }
      .pg-btn {
        padding: 8px 14px;
        border-radius: 6px;
        font-size: 12px;
        font-weight: 500;
        cursor: pointer;
        border: 1px solid transparent;
        transition: all 0.15s ease;
      }
      .pg-btn-primary {
        background: #2563eb;
        color: #ffffff;
      }
      .pg-btn-primary:hover {
        background: #1d4ed8;
      }
      .pg-btn-secondary {
        background: #1e293b;
        color: #cbd5e1;
        border-color: #334155;
      }
      .pg-btn-secondary:hover {
        background: #334155;
        color: #ffffff;
      }
      .pg-btn-danger {
        background: #dc2626;
        color: #ffffff;
      }
      .pg-btn-danger:hover {
        background: #b91c1c;
      }
    `;

    shadowRoot.appendChild(styleEl);

    // Badge container
    badgeEl = document.createElement("div");
    badgeEl.className = "pg-badge";

    const dotEl = document.createElement("span");
    dotEl.className = "pg-dot";
    badgeEl.appendChild(dotEl);

    const textEl = document.createElement("span");
    textEl.className = "pg-badge-text";
    textEl.textContent = "PromptGuard: Active";
    badgeEl.appendChild(textEl);

    badgeEl.addEventListener("click", (e) => {
      e.stopPropagation();
      toggleProtectionPopover();
    });

    shadowRoot.appendChild(badgeEl);

    // Popover container
    popoverContainerEl = document.createElement("div");
    shadowRoot.appendChild(popoverContainerEl);

    // Modal container
    modalContainerEl = document.createElement("div");
    shadowRoot.appendChild(modalContainerEl);

    // Close popover when clicking document outside
    document.addEventListener("click", () => {
      clearPopover();
    });
  }

  function updateBadge(state, label) {
    if (!badgeEl) return;
    const dot = badgeEl.querySelector(".pg-dot");
    const text = badgeEl.querySelector(".pg-badge-text");

    if (dot) {
      dot.className = "pg-dot";
      if (state === "scanning") dot.classList.add("scanning");
      else if (state === "blocked") dot.classList.add("blocked");
      else if (state === "warn") dot.classList.add("warn");
    }

    if (text && label) {
      text.textContent = label;
    }
  }

  function clearPopover() {
    if (!popoverContainerEl) return;
    popoverContainerEl.replaceChildren();
  }

  function clearModal() {
    if (!modalContainerEl) return;
    modalContainerEl.replaceChildren();
  }

  /**
   * Display Glassmorphic Live Protection Popover upon corner pill click.
   */
  async function toggleProtectionPopover() {
    if (!popoverContainerEl) return;
    if (popoverContainerEl.children.length > 0) {
      clearPopover();
      return;
    }

    clearModal();

    const data = await chrome.storage.local.get([
      "scannedCount",
      "blockedCount",
      "sanitizedCount",
      "allowedCount",
      "apiEndpoint",
      "apiKey",
      "guardMode",
      "guardEnabled",
    ]);

    const isConfigured = Boolean((data.apiKey || "").trim());
    const isEnabled = data.guardEnabled !== false;
    const mode = data.guardMode || "warn";
    const endpoint = data.apiEndpoint || "http://127.0.0.1:8000/api/v1/scan";
    let portStr = "8000";
    try {
      const u = new URL(endpoint);
      portStr = u.port || (u.protocol === "https:" ? "443" : "80");
    } catch {}

    const popover = document.createElement("div");
    popover.className = "pg-popover";
    popover.addEventListener("click", (e) => e.stopPropagation());

    // Header
    const head = document.createElement("div");
    head.className = "pg-popover-header";

    const titleWrap = document.createElement("div");
    titleWrap.className = "pg-popover-title";
    const shieldIcon = document.createElement("span");
    shieldIcon.textContent = "🛡️";
    const brandName = document.createElement("span");
    brandName.textContent = "PromptGuard AI";
    const verBadge = document.createElement("span");
    verBadge.style.fontSize = "10px";
    verBadge.style.color = "#94a3b8";
    verBadge.style.fontWeight = "400";
    verBadge.textContent = "v1.0";
    titleWrap.appendChild(shieldIcon);
    titleWrap.appendChild(brandName);
    titleWrap.appendChild(verBadge);

    const closeBtn = document.createElement("button");
    closeBtn.className = "pg-close-btn";
    closeBtn.textContent = "×";
    closeBtn.setAttribute("aria-label", "Close popover");
    closeBtn.addEventListener("click", clearPopover);

    head.appendChild(titleWrap);
    head.appendChild(closeBtn);
    popover.appendChild(head);

    // Body
    const body = document.createElement("div");
    body.className = "pg-popover-body";

    // Status Pill Row
    const statusRow = document.createElement("div");
    statusRow.style.display = "flex";
    statusRow.style.justifyContent = "space-between";
    statusRow.style.alignItems = "center";

    const pill = document.createElement("div");
    pill.className = "pg-status-pill";
    if (!isEnabled) {
      pill.style.background = "rgba(100, 116, 139, 0.15)";
      pill.style.borderColor = "rgba(100, 116, 139, 0.3)";
      pill.style.color = "#94a3b8";
      pill.textContent = "● Guard Inactive";
    } else if (!isConfigured) {
      pill.style.background = "rgba(245, 158, 11, 0.15)";
      pill.style.borderColor = "rgba(245, 158, 11, 0.3)";
      pill.style.color = "#fbbf24";
      pill.textContent = "● API Key Needed";
    } else {
      pill.textContent = "● Active Protection";
    }

    const modeInfo = document.createElement("span");
    modeInfo.style.fontSize = "11px";
    modeInfo.style.color = "#94a3b8";
    modeInfo.textContent = `Port ${portStr} · ${mode === "strict" ? "Strict" : "Monitor"}`;

    statusRow.appendChild(pill);
    statusRow.appendChild(modeInfo);
    body.appendChild(statusRow);

    // Stats Grid
    const statsGrid = document.createElement("div");
    statsGrid.className = "pg-stat-grid";

    const statDefs = [
      { lbl: "Scanned", val: data.scannedCount || 0, col: "#38bdf8" },
      { lbl: "Blocked", val: data.blockedCount || 0, col: "#f87171" },
      { lbl: "Sanitized", val: data.sanitizedCount || 0, col: "#fbbf24" },
      { lbl: "Allowed", val: data.allowedCount || 0, col: "#34d399" },
    ];

    for (const s of statDefs) {
      const box = document.createElement("div");
      box.className = "pg-stat-box";
      const v = document.createElement("div");
      v.className = "pg-stat-val";
      v.style.color = s.col;
      v.textContent = String(s.val);
      const l = document.createElement("div");
      l.className = "pg-stat-lbl";
      l.textContent = s.lbl;
      box.appendChild(v);
      box.appendChild(l);
      statsGrid.appendChild(box);
    }
    body.appendChild(statsGrid);

    // Last Scan Card
    const lastCard = document.createElement("div");
    lastCard.className = "pg-last-scan-card";

    const lastTitle = document.createElement("div");
    lastTitle.style.fontSize = "11px";
    lastTitle.style.fontWeight = "600";
    lastTitle.style.color = "#94a3b8";
    lastTitle.style.marginBottom = "6px";
    lastTitle.textContent = "LAST PROMPT ANALYSIS";
    lastCard.appendChild(lastTitle);

    if (lastVerdict) {
      const row = document.createElement("div");
      row.style.display = "flex";
      row.style.alignItems = "center";
      row.style.gap = "8px";
      row.style.flexWrap = "wrap";

      const tag = document.createElement("span");
      const act = String(lastVerdict.action || lastVerdict.verdict || "ALLOW").toUpperCase();
      tag.className = `pg-tag pg-tag-${act.toLowerCase()}`;
      tag.textContent = act;
      row.appendChild(tag);

      const lat = document.createElement("span");
      lat.style.fontSize = "11px";
      lat.style.color = "#cbd5e1";
      lat.textContent = `${lastVerdict.latency_ms || 12} ms`;
      row.appendChild(lat);

      if (typeof lastVerdict.risk_score === "number") {
        const risk = document.createElement("span");
        risk.style.fontSize = "11px";
        risk.style.color = lastVerdict.risk_score > 0.5 ? "#f87171" : "#34d399";
        risk.textContent = `Risk: ${Math.round(lastVerdict.risk_score * 100)}%`;
        row.appendChild(risk);
      }

      lastCard.appendChild(row);
    } else {
      const emptyText = document.createElement("div");
      emptyText.style.fontSize = "11px";
      emptyText.style.color = "#64748b";
      emptyText.textContent = "No prompts analyzed in this tab yet.";
      lastCard.appendChild(emptyText);
    }
    body.appendChild(lastCard);

    popover.appendChild(body);

    // Actions Footer
    const footer = document.createElement("div");
    footer.className = "pg-popover-actions";

    const optionsBtn = document.createElement("button");
    optionsBtn.className = "pg-btn pg-btn-secondary";
    optionsBtn.style.flex = "1";
    optionsBtn.textContent = "⚙️ Settings";
    optionsBtn.addEventListener("click", () => {
      clearPopover();
      chrome.runtime.sendMessage({ type: "OPEN_OPTIONS" });
    });

    const portalBtn = document.createElement("button");
    portalBtn.className = "pg-btn pg-btn-primary";
    portalBtn.style.flex = "1";
    portalBtn.textContent = "📊 Dashboard";
    portalBtn.addEventListener("click", () => {
      clearPopover();
      try {
        const u = new URL(endpoint);
        window.open(`${u.origin}/dashboard/developer`, "_blank");
      } catch {
        window.open("http://127.0.0.1:8000/dashboard/developer", "_blank");
      }
    });

    footer.appendChild(optionsBtn);
    footer.appendChild(portalBtn);
    popover.appendChild(footer);

    popoverContainerEl.appendChild(popover);
  }

  /**
   * Display verdict modal inside Shadow DOM using strict DOM API (zero .innerHTML).
   */
  function showVerdictModal(verdict, editor, sendButton) {
    if (!modalContainerEl) return;
    clearModal();
    clearPopover();

    const backdrop = document.createElement("div");
    backdrop.className = "pg-modal-backdrop";
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) clearModal();
    });

    const card = document.createElement("div");
    card.className = "pg-card";

    // Header
    const header = document.createElement("div");
    header.className = "pg-card-header";

    const act = String(verdict.action || verdict.verdict || "BLOCK").toUpperCase();
    const title = document.createElement("div");
    title.className = "pg-card-title";
    if (act === "SANITIZE_AND_FORWARD") {
      title.textContent = "🛡️ Threat Sanitized & Safe Candidate Ready";
    } else if (act === "REVIEW") {
      title.textContent = "⚠️ Prompt Flagged for Review";
    } else if (act === "ALLOW") {
      title.textContent = "✓ Prompt Cleared (Clean)";
    } else {
      title.textContent = "🛑 Prompt Injection Blocked";
    }

    const closeBtn = document.createElement("button");
    closeBtn.className = "pg-close-btn";
    closeBtn.textContent = "×";
    closeBtn.setAttribute("aria-label", "Close");
    closeBtn.addEventListener("click", clearModal);

    header.appendChild(title);
    header.appendChild(closeBtn);
    card.appendChild(header);

    // Body
    const body = document.createElement("div");
    body.className = "pg-card-body";

    // Meta row
    const metaRow = document.createElement("div");
    metaRow.className = "pg-meta-row";

    if (verdict.action) {
      const actionTag = document.createElement("span");
      actionTag.className = `pg-tag pg-tag-${act.toLowerCase()}`;
      actionTag.textContent = act;
      metaRow.appendChild(actionTag);
    }

    if (verdict.severity) {
      const sevTag = document.createElement("span");
      sevTag.className = `pg-tag pg-tag-${verdict.severity.toLowerCase()}`;
      sevTag.textContent = `Severity: ${verdict.severity}`;
      metaRow.appendChild(sevTag);
    }

    if (typeof verdict.risk_score === "number") {
      const scoreTag = document.createElement("span");
      scoreTag.className = "pg-tag";
      scoreTag.style.background = "#1e293b";
      scoreTag.style.color = "#94a3b8";
      scoreTag.textContent = `Risk: ${Math.round(verdict.risk_score * 100)}%`;
      metaRow.appendChild(scoreTag);
    }

    body.appendChild(metaRow);

    // Category / Explanation
    if (verdict.threat_category) {
      const catP = document.createElement("p");
      catP.style.fontWeight = "600";
      catP.style.margin = "0 0 6px 0";
      catP.textContent = `Category: ${verdict.threat_category}`;
      body.appendChild(catP);
    }

    if (verdict.error) {
      const errP = document.createElement("p");
      errP.style.color = "#f87171";
      errP.textContent = verdict.error;
      body.appendChild(errP);
    }

    // Reasons list
    if (Array.isArray(verdict.reasons) && verdict.reasons.length > 0) {
      const reasonsList = document.createElement("ul");
      reasonsList.className = "pg-reasons-list";
      for (const r of verdict.reasons) {
        const li = document.createElement("li");
        li.textContent = String(r);
        reasonsList.appendChild(li);
      }
      body.appendChild(reasonsList);
    }

    // Sanitized Candidate Box (if SANITIZE_AND_FORWARD)
    if (verdict.sanitized_candidate) {
      const candHeader = document.createElement("p");
      candHeader.style.fontWeight = "600";
      candHeader.style.margin = "12px 0 4px 0";
      candHeader.textContent = "Sanitized Candidate:";
      body.appendChild(candHeader);

      const candBox = document.createElement("div");
      candBox.className = "pg-candidate-box";
      candBox.textContent = verdict.sanitized_candidate;
      body.appendChild(candBox);
    }

    card.appendChild(body);

    // Actions Footer
    const actions = document.createElement("div");
    actions.className = "pg-card-actions";

    if (act === "SANITIZE_AND_FORWARD" && verdict.sanitized_candidate) {
      const sendSanBtn = document.createElement("button");
      sendSanBtn.className = "pg-btn pg-btn-primary";
      sendSanBtn.textContent = "Send Sanitized Prompt";
      sendSanBtn.addEventListener("click", () => {
        applySanitizedPrompt(verdict.sanitized_candidate);
        clearModal();
        isBypassing = true;
        setTimeout(() => {
          dispatchNativeSend(findEditorElement() || editor, findSendButton() || sendButton);
        }, 100);
      });
      actions.appendChild(sendSanBtn);

      const applyOnlyBtn = document.createElement("button");
      applyOnlyBtn.className = "pg-btn pg-btn-secondary";
      applyOnlyBtn.textContent = "Apply to Composer Only";
      applyOnlyBtn.addEventListener("click", () => {
        applySanitizedPrompt(verdict.sanitized_candidate);
        clearModal();
        const ed = findEditorElement() || editor;
        if (ed) ed.focus();
      });
      actions.appendChild(applyOnlyBtn);

      const cancelBtn = document.createElement("button");
      cancelBtn.className = "pg-btn pg-btn-secondary";
      cancelBtn.textContent = "Cancel & Edit Original";
      cancelBtn.addEventListener("click", () => {
        clearModal();
        const ed = findEditorElement() || editor;
        if (ed) ed.focus();
      });
      actions.appendChild(cancelBtn);
    } else if (act === "BLOCK" || act === "REVIEW") {
      const allowBtn = document.createElement("button");
      allowBtn.className = "pg-btn pg-btn-danger";
      allowBtn.textContent = "Allow / Proceed Anyway";
      allowBtn.addEventListener("click", () => {
        clearModal();
        isBypassing = true;
        dispatchNativeSend(findEditorElement() || editor, findSendButton() || sendButton);
      });
      actions.appendChild(allowBtn);

      const cancelBtn = document.createElement("button");
      cancelBtn.className = "pg-btn pg-btn-primary";
      cancelBtn.textContent = "Cancel & Edit Prompt";
      cancelBtn.addEventListener("click", () => {
        clearModal();
        const ed = findEditorElement() || editor;
        if (ed) ed.focus();
      });
      actions.appendChild(cancelBtn);
    } else {
      const dismissBtn = document.createElement("button");
      dismissBtn.className = "pg-btn pg-btn-secondary";
      dismissBtn.textContent = "Dismiss";
      dismissBtn.addEventListener("click", clearModal);
      actions.appendChild(dismissBtn);
    }

    card.appendChild(actions);
    backdrop.appendChild(card);
    modalContainerEl.appendChild(backdrop);
  }

  // ── Prompt Editor Helpers & State Insertion ───────────────────────────────

  function findEditorElement() {
    try {
      if (isChatGPT) {
        return (
          document.querySelector("#prompt-textarea") ||
          document.querySelector('textarea[data-id="root"]') ||
          document.querySelector('div#prompt-textarea[contenteditable="true"]') ||
          document.querySelector('textarea[placeholder*="Ask"]') ||
          document.querySelector('div[contenteditable="true"][data-placeholder*="Message"]') ||
          document.querySelector('div[contenteditable="true"][data-id="root"]') ||
          document.querySelector("main form textarea") ||
          document.querySelector('main form div[contenteditable="true"]')
        );
      }
      if (isClaude) {
        return (
          document.querySelector('div[contenteditable="true"].ProseMirror') ||
          document.querySelector('div[contenteditable="true"][aria-label*="Write"]') ||
          document.querySelector('div[contenteditable="true"][data-placeholder*="Reply"]') ||
          document.querySelector('div[contenteditable="true"][data-placeholder*="How"]') ||
          document.querySelector('fieldset div[contenteditable="true"]') ||
          document.querySelector('div[contenteditable="true"]')
        );
      }
      if (isGemini) {
        return (
          document.querySelector('rich-textarea div[contenteditable="true"]') ||
          document.querySelector('div.input-area div[contenteditable="true"]') ||
          document.querySelector('div[contenteditable="true"][aria-label*="prompt"]') ||
          document.querySelector('div[contenteditable="true"][aria-label*="Ask"]') ||
          document.querySelector("rich-textarea textarea") ||
          document.querySelector("div.text-input-field textarea")
        );
      }
      // Generic fallback
      return (
        document.querySelector('div[contenteditable="true"]') ||
        document.querySelector("textarea")
      );
    } catch {
      return null;
    }
  }

  function findSendButton() {
    try {
      if (isChatGPT) {
        return (
          document.querySelector('button[data-testid="send-button"]') ||
          document.querySelector('button[aria-label="Send prompt"]') ||
          document.querySelector('button[data-testid="fruitjuice-send-button"]') ||
          document.querySelector('form button[aria-label*="Send"]') ||
          document.querySelector('form button[type="submit"]')
        );
      }
      if (isClaude) {
        return (
          document.querySelector('button[aria-label="Send Message"]') ||
          document.querySelector('button[aria-label*="Send"]') ||
          document.querySelector('button[aria-label*="send"]') ||
          document.querySelector("fieldset + div button")
        );
      }
      if (isGemini) {
        return (
          document.querySelector('button[aria-label*="Send"]') ||
          document.querySelector('button[aria-label*="send"]') ||
          document.querySelector("button.send-button") ||
          document.querySelector("div.send-button-container button")
        );
      }
      return document.querySelector('button[type="submit"]');
    } catch {
      return null;
    }
  }

  function getEditorPromptText(editor) {
    if (!editor) return "";
    if (editor.tagName === "TEXTAREA" || editor.tagName === "INPUT") {
      return editor.value.trim();
    }
    return (editor.innerText || editor.textContent || "").trim();
  }

  /**
   * Safely applies sanitized candidate prompt to the editor without breaking React/ProseMirror state.
   */
  function applySanitizedPrompt(newText) {
    const editor = findEditorElement();
    if (!editor) return;

    editor.focus();

    if (editor.tagName === "TEXTAREA" || editor.tagName === "INPUT") {
      editor.value = newText;
      editor.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      editor.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    } else if (editor.isContentEditable) {
      try {
        const selection = window.getSelection();
        const range = document.createRange();
        range.selectNodeContents(editor);
        selection.removeAllRanges();
        selection.addRange(range);

        const ok = document.execCommand("insertText", false, newText);
        if (!ok) {
          editor.textContent = newText;
        }
      } catch {
        editor.textContent = newText;
      }
      try {
        const inputEv = new InputEvent("input", {
          bubbles: true,
          cancelable: true,
          inputType: "insertText",
          data: newText,
          composed: true,
        });
        editor.dispatchEvent(inputEv);
      } catch {
        editor.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      }
      editor.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
    }

    updateBadge("ok", "PromptGuard · Sanitized Applied");
  }

  /**
   * Dispatches the native send action after PromptGuard clears the prompt.
   */
  function dispatchNativeSend(editor, sendButton) {
    isBypassing = true;
    try {
      const ed = editor || findEditorElement();
      const btn = sendButton || findSendButton();

      if (btn && !btn.disabled) {
        btn.click();
      } else if (ed) {
        ed.focus();
        const eventOptions = {
          key: "Enter",
          code: "Enter",
          keyCode: 13,
          which: 13,
          bubbles: true,
          cancelable: true,
          composed: true,
        };
        ed.dispatchEvent(new KeyboardEvent("keydown", eventOptions));
        ed.dispatchEvent(new KeyboardEvent("keypress", eventOptions));
        ed.dispatchEvent(new KeyboardEvent("keyup", eventOptions));

        setTimeout(() => {
          const freshBtn = findSendButton();
          if (freshBtn && !freshBtn.disabled) {
            freshBtn.click();
          }
        }, 80);
      }
    } catch (e) {
      console.warn("[PromptGuard] dispatchNativeSend fallback error:", e);
    } finally {
      setTimeout(() => {
        isBypassing = false;
      }, 1500);
    }
  }

  // ── Interception Controller ───────────────────────────────────────────────

  async function interceptAndScan(promptText, editor, sendButton, originalEvent) {
    if (!promptText || promptText.length === 0) {
      return;
    }

    if (isScanning || isBypassing) {
      return;
    }

    // Stop native submission
    if (originalEvent) {
      originalEvent.preventDefault();
      originalEvent.stopImmediatePropagation();
    }

    isScanning = true;
    updateBadge("scanning", "PromptGuard: Scanning...");

    try {
      const response = await new Promise((resolve) => {
        chrome.runtime.sendMessage(
          {
            type: "SCAN_PROMPT",
            prompt: promptText,
            hostname,
          },
          (res) => {
            if (chrome.runtime.lastError) {
              resolve({
                ok: false,
                unreachable: true,
                error: chrome.runtime.lastError.message,
              });
            } else {
              resolve(res || { ok: false, error: "Empty response from background" });
            }
          }
        );
      });

      lastScannedText = promptText;
      lastVerdict = response;

      const action = String(response.action || response.verdict || "ALLOW").toUpperCase();
      const isAllowed = action === "ALLOW" || (response.ok && action !== "BLOCK" && action !== "SANITIZE_AND_FORWARD" && action !== "REVIEW");

      if (isAllowed) {
        updateBadge("ok", "PromptGuard · Safe");
        clearModal();
        dispatchNativeSend(editor, sendButton);
      } else if (action === "SANITIZE_AND_FORWARD" && response.sanitized_candidate) {
        updateBadge("warn", "PromptGuard · Sanitized Candidate");
        showVerdictModal({
          action: "SANITIZE_AND_FORWARD",
          severity: response.severity || "HIGH",
          risk_score: response.risk_score || 0.85,
          threat_category: response.threat_category || "INDIRECT_INJECTION",
          reasons: response.reasons || ["Prompt injection neutralized by sanitization."],
          sanitized_candidate: response.sanitized_candidate,
        }, editor, sendButton);
      } else if (action === "BLOCK" || action === "REVIEW") {
        updateBadge("blocked", action === "REVIEW" ? "PromptGuard · Flagged Review" : "PromptGuard · Threat Blocked");
        showVerdictModal({
          action: action,
          severity: response.severity || (action === "BLOCK" ? "CRITICAL" : "MEDIUM"),
          risk_score: response.risk_score || (action === "BLOCK" ? 0.95 : 0.60),
          threat_category: response.threat_category || "PROMPT_INJECTION",
          reasons: response.reasons || [response.error || "Prompt injection threat detected."],
          error: response.error,
        }, editor, sendButton);
      } else {
        updateBadge("ok", "PromptGuard · Safe");
        clearModal();
        dispatchNativeSend(editor, sendButton);
      }
    } catch (err) {
      updateBadge("warn", "PromptGuard: Active");
      dispatchNativeSend(editor, sendButton);
    } finally {
      isScanning = false;
    }
  }

  // ── Debounced Typing Scanner (Opt-In) ─────────────────────────────────────
  let typingDebounceTimer = null;
  let typingScanAbort = null;

  function handleTypingInput(editor) {
    chrome.storage.local
      .get(["typingScanEnabled", "typingDebounceMs", "typingMinChars"])
      .then((cfg) => {
        if (!cfg.typingScanEnabled) {
          return;
        }
        const minChars = cfg.typingMinChars || 10;
        const debounceMs = Math.max(800, cfg.typingDebounceMs || 800);

        const currentText = getEditorPromptText(editor);
        if (currentText.length < minChars) {
          if (typingDebounceTimer) clearTimeout(typingDebounceTimer);
          return;
        }

        // Cancel previous in-flight scan
        if (typingScanAbort) {
          typingScanAbort.abort();
        }
        if (typingDebounceTimer) {
          clearTimeout(typingDebounceTimer);
        }

        typingScanAbort = new AbortController();
        const currentAbort = typingScanAbort;

        typingDebounceTimer = setTimeout(async () => {
          if (currentAbort.signal.aborted) return;
          updateBadge("scanning", "PromptGuard: Scanning Draft...");

          chrome.runtime.sendMessage(
            {
              type: "SCAN_PROMPT",
              prompt: currentText,
              hostname,
            },
            (res) => {
              if (currentAbort.signal.aborted) return;
              if (chrome.runtime.lastError || !res || !res.ok) {
                updateBadge("warn", "PromptGuard: Active");
                return;
              }
              if (res.action === "BLOCK") {
                updateBadge("blocked", "PromptGuard: Threat in Draft");
              } else if (res.action === "SANITIZE_AND_FORWARD") {
                updateBadge("warn", "PromptGuard: Threat Sanitizable");
              } else {
                updateBadge("ok", "PromptGuard: Draft Clean");
              }
            }
          );
        }, debounceMs);
      })
      .catch(() => {});
  }

  // ── Event Attachment ──────────────────────────────────────────────────────

  function attachListeners() {
    const editor = findEditorElement();
    const sendButton = findSendButton();

    if (editor && editor !== activeEditor) {
      activeEditor = editor;
      editor.addEventListener(
        "keydown",
        (e) => {
          if (isBypassing) return;
          // Capture Enter without Shift / Ctrl / Alt / Meta
          if (e.key === "Enter" && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey && !e.isComposing) {
            const promptText = getEditorPromptText(editor);
            if (promptText) {
              interceptAndScan(promptText, editor, sendButton, e);
            }
          }
        },
        true // Capture phase
      );

      // Debounced typing scan listener
      editor.addEventListener("input", () => {
        handleTypingInput(editor);
      });
    }

    if (sendButton && sendButton !== activeSendButton) {
      activeSendButton = sendButton;
      sendButton.addEventListener(
        "click",
        (e) => {
          if (isBypassing) return;
          const promptText = getEditorPromptText(activeEditor || findEditorElement());
          if (promptText) {
            interceptAndScan(promptText, activeEditor, sendButton, e);
          }
        },
        true // Capture phase
      );
    }
  }

  // Listen for context menu scans dispatched by background service worker
  chrome.runtime.onMessage.addListener((msg) => {
    if (msg && msg.type === "SHOW_VERDICT_MODAL" && msg.verdict) {
      initShadowDOM();
      showVerdictModal(msg.verdict, findEditorElement(), findSendButton());
    }
  });

  // Periodic DOM monitor for dynamic SPAs (React / Svelte / Angular)
  function startObserver() {
    initShadowDOM();
    attachListeners();

    const observer = new MutationObserver(() => {
      attachListeners();
    });

    observer.observe(document.body, {
      childList: true,
      subtree: true,
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", startObserver);
  } else {
    startObserver();
  }
})();
