/**
 * PromptGuard AI — Extension Popup Controller
 *
 * Implements strict MV3 DOM security:
 * - Strictly ZERO .innerHTML, .outerHTML, or insertAdjacentHTML.
 * - All DOM elements built via document.createElement & textContent.
 * - Reactive Download Shield + Prompt Guard session telemetry and forensic inspector.
 */

document.addEventListener("DOMContentLoaded", async () => {
  const statusDot = document.getElementById("backendStatusDot");
  const statusLabel = document.getElementById("backendStatusLabel");
  const guardToggle = document.getElementById("guardToggle");
  const guardModeSelect = document.getElementById("guardModeSelect");

  const scannedMetric = document.getElementById("scannedMetric");
  const blockedMetric = document.getElementById("blockedMetric");
  const sanitizedMetric = document.getElementById("sanitizedMetric");
  const allowedMetric = document.getElementById("allowedMetric");

  const activityContainer = document.getElementById("activityContainer");
  const clearHistoryBtn = document.getElementById("clearHistoryBtn");
  const openOptionsBtn = document.getElementById("openOptionsBtn");
  const openPortalBtn = document.getElementById("openPortalBtn");

  // Quick Connect Elements
  const backendStatusPill = document.getElementById("backendStatusPill");
  const quickConnectPanel = document.getElementById("quickConnectPanel");
  const closeQuickConnectBtn = document.getElementById("closeQuickConnectBtn");
  const qcApiKey = document.getElementById("qcApiKey");
  const qcPortSelect = document.getElementById("qcPortSelect");
  const qcAutoDetectBtn = document.getElementById("qcAutoDetectBtn");
  const qcStatusMsg = document.getElementById("qcStatusMsg");
  const qcSaveBtn = document.getElementById("qcSaveBtn");

  // Tabs & Download File Shield Elements
  const tabBtnDownloadShield = document.getElementById("tabBtnDownloadShield");
  const tabBtnPromptGuard = document.getElementById("tabBtnPromptGuard");
  const panelDownloadShield = document.getElementById("panelDownloadShield");
  const panelPromptGuard = document.getElementById("panelPromptGuard");

  const downloadGuardToggle = document.getElementById("downloadGuardToggle");
  const downloadPolicySelect = document.getElementById("downloadPolicySelect");
  const downloadAuthStatusLine = document.getElementById("downloadAuthStatusLine");
  const manualScanBtn = document.getElementById("manualScanBtn");
  const manualFileInput = document.getElementById("manualFileInput");
  const manualScanStatus = document.getElementById("manualScanStatus");

  const dlDetailEmpty = document.getElementById("dlDetailEmpty");
  const dlDetailContent = document.getElementById("dlDetailContent");
  const dlDetailVerdictBadge = document.getElementById("dlDetailVerdictBadge");
  const dlDetailRiskScore = document.getElementById("dlDetailRiskScore");
  const dlDetailFilename = document.getElementById("dlDetailFilename");
  const dlDetailMeta = document.getElementById("dlDetailMeta");
  const dlDetailReason = document.getElementById("dlDetailReason");
  const dlDetailBreakdownChips = document.getElementById("dlDetailBreakdownChips");
  const dlDetailFindingsWrap = document.getElementById("dlDetailFindingsWrap");
  const dlDetailFindingsList = document.getElementById("dlDetailFindingsList");
  const openForensicConsoleBtn = document.getElementById("openForensicConsoleBtn");

  const downloadHistoryList = document.getElementById("downloadHistoryList");
  const clearDownloadHistoryBtn = document.getElementById("clearDownloadHistoryBtn");

  const storage = await chrome.storage.local.get([
    "apiEndpoint",
    "apiKey",
    "guardEnabled",
    "guardMode",
    "scannedCount",
    "blockedCount",
    "sanitizedCount",
    "allowedCount",
    "recentEvents",
    "downloadGuardEnabled",
    "downloadPolicyMode",
    "recentDownloadScans",
    "activeDownloadReport",
  ]);

  const guardEnabled = storage.guardEnabled !== undefined ? storage.guardEnabled : true;
  const guardMode = storage.guardMode || "warn";
  const dlGuardEnabled = storage.downloadGuardEnabled !== undefined ? storage.downloadGuardEnabled : true;
  const dlPolicyMode = storage.downloadPolicyMode || "strict";
  let apiKey = (storage.apiKey || "").trim();
  let currentEndpoint = storage.apiEndpoint || "http://127.0.0.1:8000/api/v1/scan";
  let activeReport = storage.activeDownloadReport || (Array.isArray(storage.recentDownloadScans) ? storage.recentDownloadScans[0] : null);

  function getBaseOrigin(endpoint) {
    try {
      let ep = (endpoint || "http://127.0.0.1:8000").trim();
      if (!ep.startsWith("http://") && !ep.startsWith("https://")) ep = `http://${ep}`;
      return new URL(ep).origin;
    } catch {
      return "http://127.0.0.1:8000";
    }
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function normalizePct(val) {
    const n = Number(val || 0);
    if (n > 0 && n < 1) return Math.round(n * 100);
    return Math.min(100, Math.max(0, Math.round(n)));
  }

  // Tab Switching
  function activateTab(tabName) {
    const isDl = tabName === "download";
    if (tabBtnDownloadShield) {
      tabBtnDownloadShield.classList.toggle("pg-tab-active", isDl);
      tabBtnDownloadShield.setAttribute("aria-selected", isDl ? "true" : "false");
    }
    if (tabBtnPromptGuard) {
      tabBtnPromptGuard.classList.toggle("pg-tab-active", !isDl);
      tabBtnPromptGuard.setAttribute("aria-selected", !isDl ? "true" : "false");
    }
    if (panelDownloadShield) panelDownloadShield.classList.toggle("pg-hidden", !isDl);
    if (panelPromptGuard) panelPromptGuard.classList.toggle("pg-hidden", isDl);
  }

  if (tabBtnDownloadShield) {
    tabBtnDownloadShield.addEventListener("click", () => activateTab("download"));
  }
  if (tabBtnPromptGuard) {
    tabBtnPromptGuard.addEventListener("click", () => activateTab("prompt"));
  }

  // Controls Wiring
  if (guardToggle) {
    guardToggle.checked = guardEnabled;
    guardToggle.addEventListener("change", async (e) => {
      await chrome.storage.local.set({ guardEnabled: e.target.checked });
    });
  }

  if (guardModeSelect) {
    guardModeSelect.value = guardMode;
    guardModeSelect.addEventListener("change", async (e) => {
      await chrome.storage.local.set({ guardMode: e.target.value });
    });
  }

  if (downloadGuardToggle) {
    downloadGuardToggle.checked = dlGuardEnabled;
    downloadGuardToggle.addEventListener("change", async (e) => {
      await chrome.storage.local.set({ downloadGuardEnabled: e.target.checked });
      checkHealth(apiKey, currentEndpoint);
    });
  }

  if (downloadPolicySelect) {
    downloadPolicySelect.value = dlPolicyMode;
    downloadPolicySelect.addEventListener("change", async (e) => {
      await chrome.storage.local.set({ downloadPolicyMode: e.target.value });
    });
  }

  // Quick Connect State
  if (qcApiKey) qcApiKey.value = apiKey;
  if (qcPortSelect) {
    qcPortSelect.value = currentEndpoint.includes(":8001")
      ? "http://127.0.0.1:8001/api/v1/scan"
      : "http://127.0.0.1:8000/api/v1/scan";
  }

  if (backendStatusPill && quickConnectPanel) {
    backendStatusPill.addEventListener("click", () => {
      quickConnectPanel.classList.toggle("pg-hidden");
    });
  }
  if (closeQuickConnectBtn && quickConnectPanel) {
    closeQuickConnectBtn.addEventListener("click", () => {
      quickConnectPanel.classList.add("pg-hidden");
    });
  }

  if (qcAutoDetectBtn && qcStatusMsg && qcPortSelect) {
    qcAutoDetectBtn.addEventListener("click", () => {
      qcStatusMsg.className = "pg-qc-status-msg";
      qcStatusMsg.textContent = "Scanning localhost:8000 & 8001...";
      chrome.runtime.sendMessage({ type: "CHECK_HEALTH" }, (res) => {
        if (chrome.runtime.lastError || !res || !res.ok) {
          qcStatusMsg.className = "pg-qc-status-msg error";
          qcStatusMsg.textContent = "No server responded on port 8000 or 8001";
        } else {
          const detectedPort = res.port || "8000";
          qcPortSelect.value = `http://127.0.0.1:${detectedPort}/api/v1/scan`;
          qcStatusMsg.className = "pg-qc-status-msg success";
          qcStatusMsg.textContent = `✓ Detected active server on port ${detectedPort}`;
        }
      });
    });
  }

  if (qcSaveBtn && qcApiKey && qcPortSelect && qcStatusMsg) {
    qcSaveBtn.addEventListener("click", async () => {
      const newKey = qcApiKey.value.trim();
      const newEndpoint = qcPortSelect.value.trim();
      await chrome.storage.local.set({
        apiKey: newKey,
        apiEndpoint: newEndpoint,
      });
      apiKey = newKey;
      currentEndpoint = newEndpoint;
      qcStatusMsg.className = "pg-qc-status-msg success";
      qcStatusMsg.textContent = "✓ Saved! Verifying connection...";
      checkHealth(apiKey, currentEndpoint);
      setTimeout(() => {
        if (quickConnectPanel) quickConnectPanel.classList.add("pg-hidden");
      }, 900);
    });
  }

  // Manual File Scan Picker
  if (manualScanBtn && manualFileInput) {
    manualScanBtn.addEventListener("click", () => {
      manualFileInput.value = "";
      manualFileInput.click();
    });

    manualFileInput.addEventListener("change", async () => {
      const file = manualFileInput.files && manualFileInput.files[0];
      if (!file) return;
      if (file.size === 0) {
        if (manualScanStatus) manualScanStatus.textContent = "Cannot scan an empty (0 byte) file.";
        return;
      }
      if (file.size > 100 * 1024 * 1024) {
        if (manualScanStatus) manualScanStatus.textContent = "File exceeds 100 MB safety limit.";
        return;
      }

      manualScanBtn.disabled = true;
      if (manualScanStatus) manualScanStatus.textContent = `Scanning ${file.name} (${formatBytes(file.size)})...`;

      try {
        if (file.size <= 25 * 1024 * 1024) {
          const buf = await file.arrayBuffer();
          const bytes = new Uint8Array(buf);
          const chunks = [];
          for (let i = 0; i < bytes.length; i += 0x8000) {
            chunks.push(String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000)));
          }
          const bytesBase64 = btoa(chunks.join(""));
          chrome.runtime.sendMessage(
            {
              type: "SCAN_MANUAL_FILE",
              filename: file.name,
              mimeType: file.type || "application/octet-stream",
              size: file.size,
              policyMode: downloadPolicySelect ? downloadPolicySelect.value : "strict",
              bytesBase64,
            },
            (res) => {
              manualScanBtn.disabled = false;
              if (chrome.runtime.lastError || !res) {
                if (manualScanStatus) manualScanStatus.textContent = "Scan error or service worker busy.";
                return;
              }
              if (res.entry) {
                activeReport = res.entry;
                renderDownloadDetail(res.entry);
              }
              if (manualScanStatus) {
                manualScanStatus.textContent = res.ok
                  ? `Completed: ${file.name} (${res.entry ? res.entry.verdict : "DONE"})`
                  : (res.error || "Scan completed with warnings.");
              }
            }
          );
        } else {
          // Direct multipart streaming upload for very large files (>25 MB up to 100 MB)
          const form = new FormData();
          form.append("file", file, file.name);
          form.append("policy_mode", downloadPolicySelect ? downloadPolicySelect.value : "strict");
          form.append("source_url", "manual_extension_upload");
          const headers = {};
          if (apiKey) {
            headers["X-API-Key"] = apiKey;
            headers["Authorization"] = `Bearer ${apiKey}`;
          }
          const base = getBaseOrigin(currentEndpoint);
          const resp = await fetch(`${base}/api/extension/scan-file`, { method: "POST", headers, body: form });
          const data = await resp.json();
          manualScanBtn.disabled = false;
          if (!resp.ok) {
            if (manualScanStatus) manualScanStatus.textContent = data.error || `Scan failed (HTTP ${resp.status})`;
            return;
          }
          const entry = {
            scan_id: data.scan_id || "",
            filename: data.filename || file.name,
            file_size_bytes: data.file_size_bytes || file.size,
            detected_mime: data.detected_mime || file.type || "application/octet-stream",
            sha256: data.sha256 || "",
            verdict: data.verdict || data.decision || "ALLOW",
            decision: data.decision || "ALLOW",
            risk_score: typeof data.risk_score === "number" ? Math.round(data.risk_score) : Math.round((data.overall_risk_score || 0) * 100),
            verdict_summary: data.verdict_summary || data.safe_to_open_headline || "Scan completed",
            vector_scores: data.threat_breakdown || data.vector_scores || {},
            outside_forensics: data.outside_forensics || {},
            extracted_urls_count: Array.isArray(data.extracted_urls) ? data.extracted_urls.length : 0,
            top_findings: Array.isArray(data.findings) ? data.findings.slice(0, 6) : [],
            blocked: data.decision === "BLOCK",
            blocked_deleted: false,
            api_base_url: base,
            offline: false,
            timestamp: new Date().toISOString(),
          };
          const store = await chrome.storage.local.get(["recentDownloadScans"]);
          const existing = Array.isArray(store.recentDownloadScans) ? store.recentDownloadScans : [];
          await chrome.storage.local.set({
            recentDownloadScans: [entry, ...existing].slice(0, 25),
            activeDownloadReport: entry,
          });
          activeReport = entry;
          renderDownloadDetail(entry);
          if (manualScanStatus) manualScanStatus.textContent = `Completed: ${entry.filename} (${entry.verdict})`;
        }
      } catch (err) {
        manualScanBtn.disabled = false;
        if (manualScanStatus) manualScanStatus.textContent = `Scan failed: ${err.message}`;
      }
    });
  }

  // Open Full Forensic Console Button
  if (openForensicConsoleBtn) {
    openForensicConsoleBtn.addEventListener("click", () => {
      if (!activeReport || !activeReport.scan_id) return;
      const base = activeReport.api_base_url || getBaseOrigin(currentEndpoint);
      const url = `${base}/?ext_scan_id=${encodeURIComponent(activeReport.scan_id)}#file-scanner`;
      chrome.tabs.create({ url });
    });
  }

  if (clearDownloadHistoryBtn) {
    clearDownloadHistoryBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "CLEAR_DOWNLOAD_HISTORY" }, () => {
        activeReport = null;
        renderDownloadDetail(null);
        renderDownloadHistory([]);
      });
    });
  }

  // Initial Renders
  updateMetricsDisplay(storage);
  renderActivityLog(storage.recentEvents || []);
  renderDownloadDetail(activeReport);
  renderDownloadHistory(storage.recentDownloadScans || []);
  checkHealth(apiKey, currentEndpoint);

  // Prompt Guard Footer & History
  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "CLEAR_HISTORY" }, () => {
        renderActivityLog([]);
      });
    });
  }
  if (openOptionsBtn) {
    openOptionsBtn.addEventListener("click", () => chrome.runtime.openOptionsPage());
  }
  if (openPortalBtn) {
    openPortalBtn.addEventListener("click", () => {
      const targetUrl = `${getBaseOrigin(currentEndpoint)}/dashboard/developer`;
      chrome.tabs.create({ url: targetUrl });
    });
  }

  // Reactive Storage Updates
  chrome.storage.onChanged.addListener((changes) => {
    chrome.storage.local
      .get([
        "scannedCount",
        "blockedCount",
        "sanitizedCount",
        "allowedCount",
        "recentEvents",
        "recentDownloadScans",
        "activeDownloadReport",
      ])
      .then((updated) => {
        updateMetricsDisplay(updated);
        if (changes.recentEvents) renderActivityLog(updated.recentEvents || []);
        if (changes.activeDownloadReport || changes.recentDownloadScans) {
          activeReport = updated.activeDownloadReport || (updated.recentDownloadScans && updated.recentDownloadScans[0]) || null;
          renderDownloadDetail(activeReport);
          renderDownloadHistory(updated.recentDownloadScans || []);
        }
      });
  });

  function updateMetricsDisplay(data) {
    if (scannedMetric) scannedMetric.textContent = String(data.scannedCount || 0);
    if (blockedMetric) blockedMetric.textContent = String(data.blockedCount || 0);
    if (sanitizedMetric) sanitizedMetric.textContent = String(data.sanitizedCount || 0);
    if (allowedMetric) allowedMetric.textContent = String(data.allowedCount || 0);
  }

  function checkHealth(key, endpoint) {
    chrome.runtime.sendMessage({ type: "CHECK_HEALTH", endpoint }, (res) => {
      if (chrome.runtime.lastError || !res || !res.ok) {
        if (statusDot) statusDot.className = "pg-status-dot disconnected";
        if (statusLabel) statusLabel.textContent = "Backend Offline";
        if (downloadAuthStatusLine) downloadAuthStatusLine.textContent = "Backend Offline — Start PromptGuard-AI server";
        return;
      }

      const portStr = res.port ? ` (${res.port})` : "";
      if (res.hasApiKey) {
        if (statusDot) statusDot.className = "pg-status-dot connected";
        if (statusLabel) statusLabel.textContent = `API Key Auth${portStr}`;
        if (downloadAuthStatusLine) downloadAuthStatusLine.textContent = "API Key Authenticated — Deep Forensics Active";
      } else if (res.isLocalhost) {
        if (statusDot) statusDot.className = "pg-status-dot connected";
        if (statusLabel) statusLabel.textContent = `Localhost Auto${portStr}`;
        if (downloadAuthStatusLine) downloadAuthStatusLine.textContent = "Localhost Auto-Connected (No API Key Needed)";
      } else {
        if (statusDot) statusDot.className = "pg-status-dot unconfigured";
        if (statusLabel) statusLabel.textContent = "Key Required";
        if (downloadAuthStatusLine) downloadAuthStatusLine.textContent = "Remote Server — Configure API Key in Settings";
        if (quickConnectPanel) quickConnectPanel.classList.remove("pg-hidden");
      }
    });
  }

  function renderDownloadDetail(entry) {
    if (!dlDetailEmpty || !dlDetailContent) return;
    if (!entry) {
      dlDetailEmpty.classList.remove("pg-hidden");
      dlDetailContent.classList.add("pg-hidden");
      return;
    }

    dlDetailEmpty.classList.add("pg-hidden");
    dlDetailContent.classList.remove("pg-hidden");

    const isOffline = Boolean(entry.offline || entry.verdict === "OFFLINE");
    const isBlocked = Boolean(entry.blocked || entry.verdict === "BLOCK");
    const isWarn = !isBlocked && (isOffline || entry.verdict === "SANITIZE" || entry.verdict === "CAUTION_REVIEW");

    if (dlDetailVerdictBadge) {
      dlDetailVerdictBadge.className = "pg-dl-verdict-badge";
      if (isOffline) {
        dlDetailVerdictBadge.classList.add("is-warn");
        dlDetailVerdictBadge.textContent = "BACKEND OFFLINE";
      } else if (isBlocked) {
        dlDetailVerdictBadge.classList.add("is-blocked");
        dlDetailVerdictBadge.textContent = entry.blocked_deleted ? "BLOCKED & DELETED" : "BLOCKED THREAT";
      } else if (isWarn) {
        dlDetailVerdictBadge.classList.add("is-warn");
        dlDetailVerdictBadge.textContent = "SANITIZE ADVISED";
      } else {
        dlDetailVerdictBadge.classList.add("is-safe");
        dlDetailVerdictBadge.textContent = "VERIFIED SAFE";
      }
    }

    if (dlDetailRiskScore) {
      dlDetailRiskScore.textContent = isOffline ? "UNSCANNED" : `${Math.round(entry.risk_score || 0)}% Risk`;
    }
    if (dlDetailFilename) dlDetailFilename.textContent = entry.filename || "unknown_file";
    if (dlDetailMeta) {
      const shaShort = entry.sha256 ? ` · ${entry.sha256.slice(0, 10)}...` : "";
      dlDetailMeta.textContent = `${formatBytes(entry.file_size_bytes || 0)} · ${entry.detected_mime || "unknown"}${shaShort}`;
    }
    if (dlDetailReason) {
      dlDetailReason.textContent = entry.verdict_summary || "Forensic evaluation completed.";
    }

    if (dlDetailBreakdownChips) {
      dlDetailBreakdownChips.replaceChildren();
      if (!isOffline) {
        const vs = entry.vector_scores || {};
        const out = entry.outside_forensics || {};
        const chips = [
          { label: `Malware: ${normalizePct(vs.malware_and_exploits)}%`, alert: normalizePct(vs.malware_and_exploits) > 0 },
          { label: `Injection: ${normalizePct(vs.indirect_prompt_injection)}%`, alert: normalizePct(vs.indirect_prompt_injection) > 0 },
          { label: `Phishing URLs: ${entry.extracted_urls_count || 0}`, alert: normalizePct(vs.phishing_and_malicious_links) > 0 },
          { label: `XSS/Formula: ${normalizePct(vs.xss_and_formula_injection)}%`, alert: normalizePct(vs.xss_and_formula_injection) > 0 },
        ];
        if (normalizePct(vs.stealth_and_obfuscation) > 0 || out.has_eof_overlay || out.double_extension_detected) {
          chips.push({ label: `Stealth/EOF: ${normalizePct(vs.stealth_and_obfuscation)}%`, alert: true });
        }
        for (const ch of chips) {
          const span = document.createElement("span");
          span.className = "pg-dl-chip";
          if (ch.alert) span.classList.add("is-alert");
          span.textContent = ch.label;
          dlDetailBreakdownChips.appendChild(span);
        }
      }
    }

    if (dlDetailFindingsWrap && dlDetailFindingsList) {
      dlDetailFindingsList.replaceChildren();
      const findings = Array.isArray(entry.top_findings) ? entry.top_findings : [];
      if (findings.length === 0) {
        dlDetailFindingsWrap.classList.add("pg-hidden");
      } else {
        dlDetailFindingsWrap.classList.remove("pg-hidden");
        for (const f of findings.slice(0, 5)) {
          const row = document.createElement("div");
          row.className = "pg-dl-finding-row";
          const titleSpan = document.createElement("span");
          titleSpan.className = "pg-dl-finding-title";
          titleSpan.textContent = f.title || f.category || "Threat Indicator";
          const sevSpan = document.createElement("span");
          sevSpan.className = "pg-dl-finding-sev";
          sevSpan.textContent = String(f.severity || "MEDIUM").toUpperCase();
          row.appendChild(titleSpan);
          row.appendChild(sevSpan);
          dlDetailFindingsList.appendChild(row);
        }
      }
    }

    if (openForensicConsoleBtn) {
      openForensicConsoleBtn.classList.toggle("pg-hidden", Boolean(isOffline || !entry.scan_id));
    }
  }

  function renderDownloadHistory(list) {
    if (!downloadHistoryList) return;
    downloadHistoryList.replaceChildren();

    if (!Array.isArray(list) || list.length === 0) {
      const empty = document.createElement("div");
      empty.className = "pg-empty-state";
      empty.textContent = "No recent download scans recorded.";
      downloadHistoryList.appendChild(empty);
      return;
    }

    for (const item of list.slice(0, 25)) {
      const row = document.createElement("div");
      row.className = "pg-activity-item is-selectable";
      if (activeReport && item.timestamp === activeReport.timestamp && item.filename === activeReport.filename) {
        row.classList.add("is-active-row");
      }

      row.addEventListener("click", async () => {
        activeReport = item;
        await chrome.storage.local.set({ activeDownloadReport: item });
        renderDownloadDetail(item);
        renderDownloadHistory(list);
      });

      const left = document.createElement("div");
      left.className = "pg-act-left";
      const nameSpan = document.createElement("span");
      nameSpan.className = "pg-act-host";
      nameSpan.textContent = item.filename || "downloaded_file";

      const metaSpan = document.createElement("span");
      metaSpan.className = "pg-act-time";
      const tsStr = (() => {
        try {
          return new Date(item.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
        } catch {
          return "";
        }
      })();
      metaSpan.textContent = item.offline ? `Offline · ${tsStr}` : `${Math.round(item.risk_score || 0)}% risk · ${tsStr}`;
      left.appendChild(nameSpan);
      left.appendChild(metaSpan);

      const badge = document.createElement("span");
      badge.className = "pg-act-badge";
      if (item.offline || item.verdict === "OFFLINE") {
        badge.classList.add("pg-badge-sanitize");
        badge.textContent = "Offline";
      } else if (item.blocked || item.verdict === "BLOCK") {
        badge.classList.add("pg-badge-block");
        badge.textContent = "Blocked";
      } else if (item.verdict === "SANITIZE") {
        badge.classList.add("pg-badge-sanitize");
        badge.textContent = "Sanitize";
      } else {
        badge.classList.add("pg-badge-allow");
        badge.textContent = "Safe";
      }

      row.appendChild(left);
      row.appendChild(badge);
      downloadHistoryList.appendChild(row);
    }
  }

  function renderActivityLog(events) {
    if (!activityContainer) return;
    activityContainer.replaceChildren();

    if (!Array.isArray(events) || events.length === 0) {
      const emptyDiv = document.createElement("div");
      emptyDiv.className = "pg-empty-state";
      emptyDiv.textContent = "No recent threat detections recorded.";
      activityContainer.appendChild(emptyDiv);
      return;
    }

    for (const ev of events.slice(0, 15)) {
      const itemDiv = document.createElement("div");
      itemDiv.className = "pg-activity-item";

      const leftDiv = document.createElement("div");
      leftDiv.className = "pg-act-left";

      const hostSpan = document.createElement("span");
      hostSpan.className = "pg-act-host";
      hostSpan.textContent = ev.hostname || "unknown";

      const timeSpan = document.createElement("span");
      timeSpan.className = "pg-act-time";
      try {
        const d = new Date(ev.timestamp);
        timeSpan.textContent = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
      } catch {
        timeSpan.textContent = ev.timestamp || "";
      }

      leftDiv.appendChild(hostSpan);
      leftDiv.appendChild(timeSpan);

      const badgeSpan = document.createElement("span");
      const action = String(ev.action || "ALLOW").toUpperCase();
      badgeSpan.className = "pg-act-badge";

      if (action === "BLOCK") {
        badgeSpan.classList.add("pg-badge-block");
        badgeSpan.textContent = "Blocked";
      } else if (action === "SANITIZE_AND_FORWARD") {
        badgeSpan.classList.add("pg-badge-sanitize");
        badgeSpan.textContent = "Sanitized";
      } else {
        badgeSpan.classList.add("pg-badge-allow");
        badgeSpan.textContent = "Allowed";
      }

      itemDiv.appendChild(leftDiv);
      itemDiv.appendChild(badgeSpan);
      activityContainer.appendChild(itemDiv);
    }
  }
});
