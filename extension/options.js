/**
 * PromptGuard AI — Options Page Controller
 *
 * Implements strict MV3 DOM security:
 * - Strictly ZERO .innerHTML, .outerHTML, or insertAdjacentHTML.
 * - All DOM elements manipulated exclusively via document.createElement & textContent.
 * - Robust input validation, runtime origin permission requests, and live connection health testing.
 */

document.addEventListener("DOMContentLoaded", async () => {
  // Form elements
  const endpointInput = document.getElementById("endpointInput");
  const apiKeyInput = document.getElementById("apiKeyInput");
  const toggleKeyVisibilityBtn = document.getElementById("toggleKeyVisibilityBtn");
  const testConnectionBtn = document.getElementById("testConnectionBtn");
  const testConnectionStatus = document.getElementById("testConnectionStatus");

  const modeStrict = document.getElementById("modeStrict");
  const modeWarn = document.getElementById("modeWarn");
  const typingScanToggle = document.getElementById("typingScanToggle");

  const downloadGuardToggle = document.getElementById("downloadGuardToggle");
  const dlPolicyStrict = document.getElementById("dlPolicyStrict");
  const dlPolicySanitize = document.getElementById("dlPolicySanitize");
  const dlPolicyMonitor = document.getElementById("dlPolicyMonitor");

  const resetCountersBtn = document.getElementById("resetCountersBtn");
  const purgeHistoryBtn = document.getElementById("purgeHistoryBtn");
  const purgeDownloadHistoryBtn = document.getElementById("purgeDownloadHistoryBtn");
  const saveSettingsBtn = document.getElementById("saveSettingsBtn");

  const noticeBanner = document.getElementById("noticeBanner");
  const noticeIcon = document.getElementById("noticeIcon");
  const noticeText = document.getElementById("noticeText");

  // Load existing configuration
  const config = await chrome.storage.local.get([
    "apiEndpoint",
    "apiKey",
    "guardMode",
    "typingScanEnabled",
    "downloadGuardEnabled",
    "downloadPolicyMode",
  ]);

  const devPortalLink = document.getElementById("devPortalLink");

  function updateDevPortalLink(endpoint) {
    if (!devPortalLink) return;
    try {
      const u = new URL(endpoint || "http://127.0.0.1:8000");
      devPortalLink.href = `${u.origin}/dashboard/developer`;
    } catch {}
  }

  if (endpointInput) {
    endpointInput.value = config.apiEndpoint || "http://127.0.0.1:8000/api/v1/scan";
    updateDevPortalLink(endpointInput.value);
    endpointInput.addEventListener("input", () => {
      updateDevPortalLink(endpointInput.value);
    });
  }

  if (apiKeyInput) {
    apiKeyInput.value = config.apiKey || "";
  }

  const guardMode = config.guardMode || "warn";
  if (guardMode === "strict") {
    if (modeStrict) modeStrict.checked = true;
  } else {
    if (modeWarn) modeWarn.checked = true;
  }

  if (typingScanToggle) {
    typingScanToggle.checked = Boolean(config.typingScanEnabled);
  }

  if (downloadGuardToggle) {
    downloadGuardToggle.checked = config.downloadGuardEnabled !== undefined ? Boolean(config.downloadGuardEnabled) : true;
  }

  const dlPolicy = config.downloadPolicyMode || "strict";
  if (dlPolicy === "sanitize" && dlPolicySanitize) {
    dlPolicySanitize.checked = true;
  } else if (dlPolicy === "monitor" && dlPolicyMonitor) {
    dlPolicyMonitor.checked = true;
  } else if (dlPolicyStrict) {
    dlPolicyStrict.checked = true;
  }

  // Toggle API Key Visibility
  if (toggleKeyVisibilityBtn && apiKeyInput) {
    toggleKeyVisibilityBtn.addEventListener("click", () => {
      const isPassword = apiKeyInput.type === "password";
      apiKeyInput.type = isPassword ? "text" : "password";
      toggleKeyVisibilityBtn.textContent = isPassword ? "🔒" : "👁️";
    });
  }

  // Test Connection Probe (verifies both /health and authenticated /api/v1/scan)
  if (testConnectionBtn) {
    testConnectionBtn.addEventListener("click", async () => {
      const endpoint = (endpointInput?.value || "").trim();
      const apiKey = (apiKeyInput?.value || "").trim();
      if (!endpoint) {
        showTestStatus("Please specify an API endpoint URL.", false);
        return;
      }

      // Check protocol & localhost security
      try {
        const u = new URL(endpoint);
        const isLocal = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "0.0.0.0";
        if (u.protocol === "http:" && !isLocal) {
          showTestStatus("Error: Insecure HTTP is restricted to localhost / 127.0.0.1. Production must use HTTPS.", false);
          return;
        }
      } catch {
        showTestStatus("Error: Invalid API endpoint URL format.", false);
        return;
      }

      showTestStatus("Testing connection & verifying API key...", null);

      chrome.runtime.sendMessage({ type: "TEST_CONNECTION", endpoint, apiKey }, (res) => {
        if (chrome.runtime.lastError || !res || !res.ok) {
          const err = chrome.runtime.lastError?.message || res?.error || "Connection failed";
          showTestStatus(`Connection failed: ${err}`, false);
        } else {
          showTestStatus(res.message || "Connected · Server Online · API Key Verified", true);
        }
      });
    });
  }

  // Save Settings
  if (saveSettingsBtn) {
    saveSettingsBtn.addEventListener("click", async () => {
      const endpoint = (endpointInput?.value || "").trim();
      const apiKey = (apiKeyInput?.value || "").trim();
      const selectedMode = modeStrict?.checked ? "strict" : "warn";
      const typingEnabled = Boolean(typingScanToggle?.checked);
      const dlGuardEnabled = downloadGuardToggle ? Boolean(downloadGuardToggle.checked) : true;
      const dlPolicyMode = dlPolicySanitize?.checked ? "sanitize" : (dlPolicyMonitor?.checked ? "monitor" : "strict");

      if (!endpoint) {
        showNotice("API Scan Endpoint cannot be empty.", true);
        return;
      }

      let parsedUrl = null;
      try {
        parsedUrl = new URL(endpoint);
      } catch {
        showNotice("Invalid URL format for API Scan Endpoint.", true);
        return;
      }

      const isLocal = parsedUrl.hostname === "localhost" || parsedUrl.hostname === "127.0.0.1" || parsedUrl.hostname === "0.0.0.0";

      // Reject non-localhost HTTP
      if (parsedUrl.protocol === "http:" && !isLocal) {
        showNotice("Insecure HTTP endpoints are only permitted for local development (localhost / 127.0.0.1). Remote endpoints must use https://.", true);
        return;
      }

      if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
        showNotice("API Scan Endpoint must use http:// or https:// protocol.", true);
        return;
      }

      // If custom remote HTTPS URL, request runtime host permission cleanly via user gesture
      if (parsedUrl.protocol === "https:" && !isLocal) {
        const requiredOrigin = `${parsedUrl.protocol}//${parsedUrl.host}/*`;
        if (chrome.permissions && typeof chrome.permissions.request === "function") {
          try {
            const granted = await chrome.permissions.request({
              origins: [requiredOrigin],
            });
            if (!granted) {
              showNotice(`Permission for ${parsedUrl.origin} was not granted. The extension will be unable to scan prompts via this endpoint until permission is allowed.`, true);
              return;
            }
          } catch (permErr) {
            console.warn("Permission request error:", permErr);
          }
        }
      }

      await chrome.storage.local.set({
        apiEndpoint: endpoint,
        apiKey: apiKey,
        guardMode: selectedMode,
        typingScanEnabled: typingEnabled,
        downloadGuardEnabled: dlGuardEnabled,
        downloadPolicyMode: dlPolicyMode,
      });

      // Synchronize with background worker and trigger immediate health probe
      chrome.runtime.sendMessage({
        type: "CHECK_HEALTH",
        endpoint: endpoint,
      }, (res) => {
        if (res && res.ok) {
          showNotice(`Settings saved · Connected (port ${res.port || '8000'})`, false);
        } else {
          showNotice("Settings saved. (Backend currently unreachable on port 8000/8001)", true);
        }
      });
    });
  }

  // Reset Counters
  if (resetCountersBtn) {
    resetCountersBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "RESET_COUNTERS" }, () => {
        showNotice("Session metrics reset to zero.", false);
      });
    });
  }

  // Purge History
  if (purgeHistoryBtn) {
    purgeHistoryBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "CLEAR_HISTORY" }, () => {
        showNotice("Threat interception history cleared.", false);
      });
    });
  }

  // Purge Download Scan History
  if (purgeDownloadHistoryBtn) {
    purgeDownloadHistoryBtn.addEventListener("click", () => {
      chrome.runtime.sendMessage({ type: "CLEAR_DOWNLOAD_HISTORY" }, () => {
        showNotice("Download scan history cleared.", false);
      });
    });
  }

  // ── Helpers ───────────────────────────────────────────────────────────────

  function showTestStatus(msg, isSuccess) {
    if (!testConnectionStatus) return;
    testConnectionStatus.textContent = msg;
    testConnectionStatus.className = "pg-test-status";
    if (isSuccess === true) {
      testConnectionStatus.classList.add("success");
    } else if (isSuccess === false) {
      testConnectionStatus.classList.add("error");
    }
  }

  let noticeTimeout = null;
  function showNotice(msg, isError) {
    if (!noticeBanner || !noticeText || !noticeIcon) return;
    if (noticeTimeout) clearTimeout(noticeTimeout);

    noticeText.textContent = msg;
    noticeIcon.textContent = isError ? "⚠️" : "✓";

    noticeBanner.className = "pg-notice";
    if (isError) {
      noticeBanner.classList.add("pg-notice-error");
    }

    noticeBanner.classList.remove("pg-notice-hidden");

    noticeTimeout = setTimeout(() => {
      noticeBanner.classList.add("pg-notice-hidden");
    }, 3500);
  }
});
