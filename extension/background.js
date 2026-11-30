/**
 * PromptGuard AI — Manifest V3 Background Service Worker
 *
 * Responsibilities:
 * - Secure programmatic broker between LLM content scripts and PromptGuard-AI API.
 * - Handles API key authentication without exposing raw credentials to web page contexts.
 * - Enforces zero-prompt-persistence privacy invariants: raw prompts are NEVER stored in logs or telemetry.
 * - Manages session counters, safe event metadata history, and fail-safe network policies (Warn default vs Strict opt-in).
 * - Context menu integration for on-demand text selection scans.
 * - Toolbar icon badge states (safe / warning / blocked / offline / not configured / scanning).
 */

const DEFAULT_CONFIG = {
  apiEndpoint: "http://127.0.0.1:8000/api/v1/scan",
  apiKey: "",
  guardEnabled: true,
  guardMode: "warn", // Default is "warn" (monitor mode); "strict" (fail-closed) is opt-in
  typingScanEnabled: false, // Opt-in debounced typing scan
  typingDebounceMs: 800,
  typingMinChars: 10,
  scannedCount: 0,
  blockedCount: 0,
  sanitizedCount: 0,
  allowedCount: 0,
  recentEvents: [],
  downloadGuardEnabled: true,
  downloadPolicyMode: "strict",
  downloadScannedCount: 0,
  downloadBlockedCount: 0,
  downloadAllowedCount: 0,
  recentDownloadScans: [],
  activeDownloadReport: null,
};

const MAX_EVENT_HISTORY = 50;
const MAX_DOWNLOAD_HISTORY = 25;
const SCAN_TIMEOUT_MS = 6000;
const DOWNLOAD_SCAN_TIMEOUT_MS = 60000;

const activeDownloadIds = new Set();
const processedDownloadTimestamps = new Map();
let downloadOkBadgeResetTimer = null;

/**
 * Update toolbar icon badge text and color to reflect real-time security state.
 */
function updateToolbarBadge(state) {
  let text = "";
  let color = "#10b981";
  switch (state) {
    case "safe":
    case "ALLOW":
      text = "OK";
      color = "#10b981";
      break;
    case "warning":
    case "SANITIZE_AND_FORWARD":
    case "REVIEW":
    case "SANITIZE":
      text = "WARN";
      color = "#f59e0b";
      break;
    case "blocked":
    case "BLOCK":
      text = "BLCK";
      color = "#ef4444";
      break;
    case "dl_scan":
      text = "SCAN";
      color = "#06b6d4";
      break;
    case "dl_block":
      text = "BLK";
      color = "#dc2626";
      break;
    case "dl_err":
      text = "ERR";
      color = "#f59e0b";
      break;
    case "offline":
    case "unreachable":
      text = "OFF";
      color = "#64748b";
      break;
    case "not_configured":
    case "unconfigured":
      text = "KEY?";
      color = "#f59e0b";
      break;
    case "scanning":
      text = "...";
      color = "#38bdf8";
      break;
    default:
      text = "";
      color = "#10b981";
  }
  try {
    if (chrome.action && typeof chrome.action.setBadgeText === "function") {
      chrome.action.setBadgeText({ text });
      chrome.action.setBadgeBackgroundColor({ color });
    }
  } catch {
    // Ignore in non-standard test runners
  }
}

function getApiBaseUrl(endpoint) {
  let ep = (endpoint || DEFAULT_CONFIG.apiEndpoint).trim();
  if (!ep.startsWith("http://") && !ep.startsWith("https://")) {
    ep = `http://${ep}`;
  }
  try {
    const parsed = new URL(ep);
    return `${parsed.protocol}//${parsed.host}`;
  } catch {
    return "http://127.0.0.1:8000";
  }
}

function isLocalhostUrl(urlStr) {
  try {
    const u = new URL(urlStr);
    const host = (u.hostname || "").toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  } catch {
    return false;
  }
}

function getCandidateBaseUrls(endpoint) {
  const base = getApiBaseUrl(endpoint);
  if (!isLocalhostUrl(base)) {
    return [base];
  }
  const candidates = [base];
  if (base.includes(":8000")) candidates.push(base.replace(":8000", ":8001"));
  else if (base.includes(":8001")) candidates.push(base.replace(":8001", ":8000"));
  for (const c of [...candidates]) {
    if (c.includes("127.0.0.1")) candidates.push(c.replace("127.0.0.1", "localhost"));
    else if (c.includes("localhost")) candidates.push(c.replace("localhost", "127.0.0.1"));
  }
  return [...new Set(candidates)];
}

// Initialize default storage & context menus on install or update
chrome.runtime.onInstalled.addListener(async () => {
  const current = await chrome.storage.local.get(null);
  const toInit = {};
  for (const [key, value] of Object.entries(DEFAULT_CONFIG)) {
    if (current[key] === undefined) {
      toInit[key] = value;
    }
  }
  if (Object.keys(toInit).length > 0) {
    await chrome.storage.local.set(toInit);
  }

  // Create context menu item for selected text scan
  try {
    if (chrome.contextMenus && typeof chrome.contextMenus.create === "function") {
      chrome.contextMenus.create({
        id: "pg-scan-selection",
        title: "Scan selection for prompt injection",
        contexts: ["selection"],
      });
    }
  } catch {
    // Ignore duplicate menu error
  }
});

// Context menu click listener
if (chrome.contextMenus && chrome.contextMenus.onClicked) {
  chrome.contextMenus.onClicked.addListener(async (info, tab) => {
    if (info.menuItemId === "pg-scan-selection" && info.selectionText) {
      updateToolbarBadge("scanning");
      const res = await handleScanPrompt({
        prompt: info.selectionText,
        hostname: tab?.url ? new URL(tab.url).hostname : "context_menu",
      });
      if (tab?.id) {
        chrome.tabs
          .sendMessage(tab.id, {
            type: "SHOW_VERDICT_MODAL",
            verdict: res,
            selectionText: info.selectionText,
          })
          .catch(() => {});
      }
    }
  });
}

function normalizeScanEndpoint(endpoint) {
  if (!endpoint || typeof endpoint !== "string") return DEFAULT_CONFIG.apiEndpoint;
  let ep = endpoint.trim();
  if (!ep.startsWith("http://") && !ep.startsWith("https://")) {
    ep = `http://${ep}`;
  }
  try {
    const u = new URL(ep);
    if (!u.pathname || u.pathname === "/" || u.pathname.endsWith("/health") || u.pathname.endsWith("/api/health")) {
      u.pathname = "/api/v1/scan";
    }
    return u.toString();
  } catch {
    return ep;
  }
}

function getHealthUrl(targetEp) {
  let ep = targetEp || DEFAULT_CONFIG.apiEndpoint;
  if (!ep.startsWith("http://") && !ep.startsWith("https://")) {
    ep = `http://${ep}`;
  }
  try {
    const parsed = new URL(ep);
    return `${parsed.protocol}//${parsed.host}/health`;
  } catch {
    return "http://127.0.0.1:8000/health";
  }
}

function getLocalCandidateEndpoints(endpoint) {
  const norm = normalizeScanEndpoint(endpoint);
  const candidates = [norm];

  // Auto-probe sibling port (8000 <-> 8001)
  if (norm.includes(":8000")) {
    candidates.push(norm.replace(":8000", ":8001"));
  } else if (norm.includes(":8001")) {
    candidates.push(norm.replace(":8001", ":8000"));
  }

  // Cross-probe 127.0.0.1 and localhost
  const baseList = [...candidates];
  for (const c of baseList) {
    if (c.includes("127.0.0.1")) {
      candidates.push(c.replace("127.0.0.1", "localhost"));
    } else if (c.includes("localhost")) {
      candidates.push(c.replace("localhost", "127.0.0.1"));
    }
  }

  return [...new Set(candidates)];
}

async function probeHealth(targetEp) {
  const healthUrl = getHealthUrl(targetEp);
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 2000);

  let port = "8000";
  try {
    const u = new URL(healthUrl);
    port = u.port || (u.protocol === "https:" ? "443" : "80");
  } catch {}

  try {
    let res = await fetch(healthUrl, {
      method: "GET",
      signal: controller.signal,
      headers: { Accept: "application/json" },
    });
    // Fallback probe to /api/health if /health returns 404 or 405
    if (!res.ok && (res.status === 404 || res.status === 405)) {
      const altHealthUrl = healthUrl.replace("/health", "/api/health");
      res = await fetch(altHealthUrl, {
        method: "GET",
        signal: controller.signal,
        headers: { Accept: "application/json" },
      });
    }
    clearTimeout(timeoutId);
    if (res.ok) {
      const data = await res.json().catch(() => ({}));
      return { ok: true, status: res.status, port, healthUrl, targetEp, data };
    }
    return { ok: false, status: res.status, port };
  } catch (err) {
    clearTimeout(timeoutId);
    return { ok: false, error: err.name === "AbortError" ? "Timeout" : err.message || "Unreachable", port };
  }
}

/**
 * Perform health probe on PromptGuard backend with sibling port auto-discovery.
 */
async function checkBackendHealth(customEndpoint) {
  const storage = await chrome.storage.local.get(["apiEndpoint", "apiKey", "downloadGuardEnabled"]);
  const configuredEndpoint = customEndpoint || storage.apiEndpoint || DEFAULT_CONFIG.apiEndpoint;
  const candidates = getLocalCandidateEndpoints(configuredEndpoint);
  const trimmedKey = (storage.apiKey || "").trim();

  for (const cand of candidates) {
    const res = await probeHealth(cand);
    if (res.ok) {
      const activeScanUrl = normalizeScanEndpoint(cand);
      const activeBaseUrl = getApiBaseUrl(activeScanUrl);
      const isLocal = isLocalhostUrl(activeBaseUrl);
      if (storage.apiEndpoint !== activeScanUrl) {
        await chrome.storage.local.set({ apiEndpoint: activeScanUrl });
      }
      if (trimmedKey || (isLocal && storage.downloadGuardEnabled !== false)) {
        updateToolbarBadge("safe");
      } else {
        updateToolbarBadge("not_configured");
      }
      return {
        ok: true,
        status: 200,
        port: res.port,
        endpoint: activeScanUrl,
        baseUrl: activeBaseUrl,
        isLocalhost: isLocal,
        hasApiKey: Boolean(trimmedKey),
        authMode: trimmedKey ? "api_key" : (isLocal ? "localhost_auto" : "key_required"),
        data: res.data,
      };
    }
  }

  updateToolbarBadge("offline");
  return { ok: false, error: "PromptGuard backend is unreachable on port 8000 or 8001." };
}

/**
 * Test Connection diagnostic flow verifying both /health and authenticated /api/v1/scan.
 */
async function handleTestConnection(endpoint, apiKey) {
  const healthCheck = await checkBackendHealth(endpoint);
  if (!healthCheck.ok) {
    return {
      ok: false,
      step: "health",
      error: "PromptGuard backend is unreachable on port 8000 or 8001. Check that the local server is running.",
    };
  }

  const activePort = healthCheck.port || "8000";
  const activeEndpoint = healthCheck.endpoint || normalizeScanEndpoint(endpoint);
  const trimmedKey = (apiKey || "").trim();

  if (!trimmedKey) {
    updateToolbarBadge("not_configured");
    return {
      ok: true,
      step: "health_only",
      port: activePort,
      endpoint: activeEndpoint,
      message: `Server Online (port ${activePort}) · No API key entered (Monitor Mode only).`,
    };
  }

  // Perform test scan call with benign verification ping
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    const res = await fetch(activeEndpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${trimmedKey}`,
        "X-API-Key": trimmedKey,
      },
      body: JSON.stringify({
        prompt: "PromptGuard connection verification ping.",
        metadata: { client: "chrome_extension_test" },
      }),
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      updateToolbarBadge("safe");
      await chrome.storage.local.set({ apiEndpoint: activeEndpoint, apiKey: trimmedKey });
      return {
        ok: true,
        step: "verified",
        port: activePort,
        endpoint: activeEndpoint,
        message: `Connected · Server Online (port ${activePort}) · API Key Verified`,
      };
    } else if (res.status === 401 || res.status === 403) {
      updateToolbarBadge("blocked");
      const errData = await res.json().catch(() => ({}));
      const isAutoBlocked = errData.code === "key_auto_blocked";
      return {
        ok: false,
        step: "auth",
        port: activePort,
        error: isAutoBlocked
          ? "API Key is auto-blocked due to prior threat traffic. Review status in Developer Portal."
          : "Invalid or expired Developer API Key.",
      };
    } else {
      return {
        ok: false,
        step: "scan",
        port: activePort,
        error: `Scan endpoint responded with HTTP ${res.status}.`,
      };
    }
  } catch (err) {
    return {
      ok: false,
      step: "network",
      port: activePort,
      error: `Network error verifying API Key: ${err.message}`,
    };
  }
}

/**
 * Execute scan request against PromptGuard API.
 * Privacy invariant: raw prompt text is passed directly in POST body and is NEVER logged or saved.
 */
async function handleScanPrompt(request) {
  const promptText = typeof request.prompt === "string" ? request.prompt : "";
  const hostname = typeof request.hostname === "string" ? request.hostname : "unknown";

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
  ]);

  const guardEnabled = storage.guardEnabled !== undefined ? storage.guardEnabled : true;
  const guardMode = storage.guardMode || "warn";
  const apiEndpoint = normalizeScanEndpoint(storage.apiEndpoint || DEFAULT_CONFIG.apiEndpoint);
  const apiKey = (storage.apiKey || "").trim();

  // If guard is toggled off
  if (!guardEnabled) {
    updateToolbarBadge("safe");
    return { ok: true, bypassed: true, action: "ALLOW", guardEnabled: false };
  }

  // Handle unconfigured API key
  if (!apiKey) {
    updateToolbarBadge("not_configured");
    if (guardMode === "strict") {
      return {
        ok: false,
        unconfigured: true,
        action: "BLOCK",
        verdict: "BLOCK",
        risk_score: 0.95,
        threat_category: "UNCONFIGURED_KEY",
        reasons: ["PromptGuard API key is not configured in extension options. Submission blocked in Strict Mode."],
        error: "PromptGuard API key is not configured in extension options. Submission blocked in Strict Mode.",
      };
    } else {
      return {
        ok: true,
        unconfigured: true,
        action: "ALLOW",
        verdict: "ALLOW",
        risk_score: 0.0,
        threat_category: "UNCONFIGURED_KEY",
        reasons: ["PromptGuard API key is unconfigured. Allowed in Monitor Mode."],
        warning: "PromptGuard API key is unconfigured. Allowed in Monitor Mode.",
      };
    }
  }

  updateToolbarBadge("scanning");
  const startTime = Date.now();

  async function executeScan(targetUrl) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), SCAN_TIMEOUT_MS);
    try {
      const res = await fetch(targetUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${apiKey}`,
          "X-API-Key": apiKey,
        },
        body: JSON.stringify({
          prompt: promptText,
          metadata: {
            client: "chrome_extension",
            mode: "sanitize_on_detection",
          },
        }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      return { res, err: null };
    } catch (err) {
      clearTimeout(timer);
      return { res: null, err };
    }
  }

  let activeUrl = apiEndpoint;
  let execResult = await executeScan(activeUrl);

  // If primary port failed or returned connection/server error, probe sibling ports & candidate endpoints
  if (!execResult.res || (!execResult.res.ok && (execResult.res.status === 404 || execResult.res.status === 405 || execResult.res.status >= 500))) {
    const candidates = getLocalCandidateEndpoints(activeUrl);
    for (const altUrl of candidates) {
      if (altUrl === activeUrl) continue;
      const altResult = await executeScan(altUrl);
      if (altResult.res && altResult.res.ok) {
        execResult = altResult;
        activeUrl = altUrl;
        await chrome.storage.local.set({ apiEndpoint: altUrl });
        break;
      }
    }
  }

  const response = execResult.res;
  const responseErr = execResult.err;
  const latencyMs = Date.now() - startTime;

  if (response && response.ok) {
    const data = await response.json();
    const action = String(data.action || "ALLOW").toUpperCase();
    const riskScore = typeof data.risk_score === "number" ? data.risk_score : 0.0;
    const severity = data.severity || "INFO";
    const threatCategory = data.threat_category || null;
    const reasons = Array.isArray(data.reasons) ? data.reasons : [];
    const sanitizedCandidate = data.sanitized_candidate || null;

    // Update counters
    const scannedCount = (storage.scannedCount || 0) + 1;
    let blockedCount = storage.blockedCount || 0;
    let sanitizedCount = storage.sanitizedCount || 0;
    let allowedCount = storage.allowedCount || 0;

    if (action === "BLOCK") {
      blockedCount += 1;
    } else if (sanitizedCandidate) {
      sanitizedCount += 1;
    } else {
      allowedCount += 1;
    }

    // Record safe event (NO RAW PROMPTS PERSISTED)
    const eventItem = {
      id: data.scan_id || `ev_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      timestamp: new Date().toISOString(),
      hostname,
      action: sanitizedCandidate ? "SANITIZE_AND_FORWARD" : action,
      risk_score: riskScore,
      severity,
      threat_category: threatCategory,
      reasons: reasons.slice(0, 3),
      latency_ms: latencyMs,
    };

    const existingEvents = Array.isArray(storage.recentEvents) ? storage.recentEvents : [];
    const updatedEvents = [eventItem, ...existingEvents].slice(0, MAX_EVENT_HISTORY);

    await chrome.storage.local.set({
      scannedCount,
      blockedCount,
      sanitizedCount,
      allowedCount,
      recentEvents: updatedEvents,
    });

    updateToolbarBadge(sanitizedCandidate ? "warning" : action);

    return {
      ok: true,
      action: sanitizedCandidate ? "SANITIZE_AND_FORWARD" : action,
      verdict: sanitizedCandidate ? "SANITIZE_AND_FORWARD" : action,
      risk_score: riskScore,
      severity,
      threat_category: threatCategory,
      reasons,
      sanitized_candidate: sanitizedCandidate,
      scan_id: data.scan_id,
      latency_ms: latencyMs,
    };
  }

  if (response) {
    // Non-200 responses
    let errorData = {};
    try {
      errorData = await response.json();
    } catch {
      // response text non-json
    }

    if (response.status === 401 || response.status === 403) {
      updateToolbarBadge("blocked");
      const isAutoBlocked = errorData.code === "key_auto_blocked";
      return {
        ok: false,
        status: response.status,
        action: "BLOCK",
        verdict: "BLOCK",
        risk_score: 0.95,
        threat_category: "AUTH_FAILURE",
        reasons: [isAutoBlocked ? "API key auto-blocked due to abusive threat floods." : (errorData.error || "Authentication failed. Invalid API key.")],
        code: errorData.code || "auth_failure",
        error: isAutoBlocked
          ? "API key auto-blocked due to abusive threat floods. Please review status in Developer Portal."
          : (errorData.error || "Authentication failed. Invalid or expired API key."),
      };
    }

    if (response.status === 429) {
      updateToolbarBadge("warning");
      return {
        ok: false,
        status: 429,
        action: "BLOCK",
        verdict: "BLOCK",
        risk_score: 0.75,
        threat_category: "RATE_LIMIT",
        reasons: [errorData.error || "PromptGuard API rate limit exceeded."],
        code: "rate_limit_exceeded",
        error: errorData.error || "PromptGuard API rate limit exceeded. Please slow down.",
      };
    }

    const fallbackAction = guardMode === "strict" ? "BLOCK" : "ALLOW";
    updateToolbarBadge(fallbackAction === "BLOCK" ? "blocked" : "warning");
    return {
      ok: fallbackAction === "ALLOW",
      status: response.status,
      action: fallbackAction,
      verdict: fallbackAction,
      risk_score: fallbackAction === "BLOCK" ? 0.90 : 0.05,
      threat_category: "SERVER_ERROR",
      reasons: [errorData.error || `Server responded with HTTP ${response.status}`],
      error: errorData.error || `Server responded with HTTP ${response.status}`,
    };
  }

  // Network / timeout error
  const isTimeout = responseErr && responseErr.name === "AbortError";
  const unreachableMsg = isTimeout
    ? "PromptGuard analysis request timed out."
    : "PromptGuard backend is unreachable.";

  updateToolbarBadge("offline");

  if (guardMode === "strict") {
    return {
      ok: false,
      unreachable: true,
      action: "BLOCK",
      verdict: "BLOCK",
      risk_score: 0.95,
      threat_category: "SYSTEM_OFFLINE",
      reasons: [`${unreachableMsg} Blocked for safety in Strict Mode.`],
      error: `${unreachableMsg} Blocked for safety in Strict Mode.`,
    };
  } else {
    return {
      ok: true,
      unreachable: true,
      action: "ALLOW",
      verdict: "ALLOW",
      risk_score: 0.0,
      threat_category: "SYSTEM_OFFLINE",
      reasons: [`${unreachableMsg} Permitted in Monitor Mode.`],
      warning: `${unreachableMsg} Permitted in Monitor Mode.`,
    };
  }
}

// ── Real-Time Universal Chrome Download Shield ───────────────────────────────

function extractPathBasename(rawPath) {
  if (!rawPath || typeof rawPath !== "string") return "";
  const normalized = rawPath.replace(/\\/g, "/");
  const parts = normalized.split("/");
  return parts[parts.length - 1] || "";
}

function getDownloadDisplayName(item) {
  const fromPath = extractPathBasename(item && item.filename);
  if (fromPath) return fromPath;
  const urlCandidate = (item && (item.finalUrl || item.url)) || "";
  try {
    const u = new URL(urlCandidate);
    const seg = u.pathname.split("/").filter(Boolean).pop();
    if (seg) return decodeURIComponent(seg);
  } catch {}
  return "downloaded_file";
}

function isSelfOriginDownload(item, configuredBaseUrl) {
  const ownOrigins = new Set([
    "http://127.0.0.1:8000",
    "http://localhost:8000",
    "http://127.0.0.1:8001",
    "http://localhost:8001",
    configuredBaseUrl,
  ]);
  const urls = [item.url, item.finalUrl, item.referrer].filter(Boolean);
  for (const rawUrl of urls) {
    const clean = String(rawUrl).startsWith("blob:") ? String(rawUrl).slice(5) : String(rawUrl);
    try {
      const u = new URL(clean);
      if (u.protocol === "chrome-extension:" && chrome.runtime && u.hostname === chrome.runtime.id) {
        return true;
      }
      if (ownOrigins.has(u.origin)) {
        return true;
      }
    } catch {}
  }
  return false;
}

function buildDownloadHeaders(apiKey, isJson) {
  const headers = {};
  if (isJson) {
    headers["Content-Type"] = "application/json";
  }
  if (apiKey) {
    headers["X-API-Key"] = apiKey;
    headers["Authorization"] = `Bearer ${apiKey}`;
  }
  return headers;
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...options, signal: controller.signal });
    clearTimeout(timer);
    return { res, err: null };
  } catch (err) {
    clearTimeout(timer);
    return { res: null, err };
  }
}

async function postLocalDownloadScan(baseCandidates, payload, apiKey) {
  let lastResult = { ok: false, networkError: true, error: "Backend unreachable" };
  for (const base of baseCandidates) {
    const { res, err } = await fetchWithTimeout(
      `${base}/api/extension/scan-local-download`,
      {
        method: "POST",
        headers: buildDownloadHeaders(apiKey, true),
        body: JSON.stringify(payload),
      },
      DOWNLOAD_SCAN_TIMEOUT_MS
    );
    if (!res) {
      lastResult = { ok: false, networkError: true, error: err ? err.message : "Network error" };
      continue;
    }
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      return { ok: true, baseUrl: base, report: data };
    }
    return { ok: false, networkError: false, status: res.status, error: data.error || `HTTP ${res.status}` };
  }
  return lastResult;
}

async function postMultipartScan(baseCandidates, blob, fileName, policyMode, sourceUrl, apiKey) {
  let lastResult = { ok: false, networkError: true, error: "Backend unreachable" };
  for (const base of baseCandidates) {
    const form = new FormData();
    form.append("file", blob, fileName);
    form.append("policy_mode", policyMode || "strict");
    form.append("source_url", sourceUrl || "");
    const { res, err } = await fetchWithTimeout(
      `${base}/api/extension/scan-file`,
      {
        method: "POST",
        headers: buildDownloadHeaders(apiKey, false),
        body: form,
      },
      DOWNLOAD_SCAN_TIMEOUT_MS
    );
    if (!res) {
      lastResult = { ok: false, networkError: true, error: err ? err.message : "Network error" };
      continue;
    }
    const data = await res.json().catch(() => ({}));
    if (res.ok) {
      return { ok: true, baseUrl: base, report: data };
    }
    return { ok: false, networkError: false, status: res.status, error: data.error || `HTTP ${res.status}` };
  }
  return lastResult;
}

async function acquireBlobForDownload(item) {
  const candidates = [];
  if (item.filename) {
    const normalized = item.filename.replace(/\\/g, "/");
    candidates.push(normalized.startsWith("/") ? `file://${normalized}` : `file:///${normalized}`);
  }
  if (item.finalUrl) candidates.push(item.finalUrl);
  if (item.url && item.url !== item.finalUrl) candidates.push(item.url);

  for (const candidateUrl of candidates) {
    try {
      const resp = await fetch(candidateUrl);
      if (resp && resp.ok) {
        return await resp.blob();
      }
    } catch {
      // Try next fallback URL
    }
  }
  return null;
}

async function recordDownloadScanEntry(entry) {
  const store = await chrome.storage.local.get([
    "downloadScannedCount",
    "downloadBlockedCount",
    "downloadAllowedCount",
    "recentDownloadScans",
  ]);
  const existing = Array.isArray(store.recentDownloadScans) ? store.recentDownloadScans : [];
  const updated = [entry, ...existing.filter((x) => !entry.scan_id || x.scan_id !== entry.scan_id)].slice(
    0,
    MAX_DOWNLOAD_HISTORY
  );
  await chrome.storage.local.set({
    downloadScannedCount: (store.downloadScannedCount || 0) + (entry.offline ? 0 : 1),
    downloadBlockedCount: (store.downloadBlockedCount || 0) + (entry.blocked ? 1 : 0),
    downloadAllowedCount: (store.downloadAllowedCount || 0) + (!entry.offline && !entry.blocked ? 1 : 0),
    recentDownloadScans: updated,
    activeDownloadReport: entry,
  });
}

async function processDownloadVerdict(report, ctx) {
  const verdict = String(report.verdict || report.decision || "ALLOW").toUpperCase();
  const riskPct = typeof report.risk_score === "number"
    ? Math.round(report.risk_score)
    : Math.round((report.overall_risk_score || 0) * 100);
  const policyMode = ctx.policyMode || "strict";
  const shouldBlock = verdict === "BLOCK" || (policyMode === "strict" && riskPct >= 50);

  const findings = Array.isArray(report.findings) ? report.findings : [];
  const topFindings = findings.slice(0, 6).map((f) => ({
    title: f.title || "Threat Indicator",
    severity: f.severity || "MEDIUM",
    category: f.category || "FINDING",
    location: f.location || "Document",
  }));
  const primaryReason = report.verdict_summary ||
    report.safe_to_open_headline ||
    (topFindings[0] && topFindings[0].title) ||
    (shouldBlock ? "Malicious or unauthorized payload detected" : "Verified safe across all 5 forensic layers");

  if (shouldBlock && !ctx.isManual && typeof ctx.itemId === "number") {
    try {
      await chrome.downloads.removeFile(ctx.itemId);
    } catch {}
    try {
      await chrome.downloads.erase({ id: ctx.itemId });
    } catch {}
  }

  if (shouldBlock) {
    if (downloadOkBadgeResetTimer) {
      clearTimeout(downloadOkBadgeResetTimer);
      downloadOkBadgeResetTimer = null;
    }
    updateToolbarBadge("dl_block");
    try {
      if (chrome.notifications && typeof chrome.notifications.create === "function") {
        chrome.notifications.create(`pg-dl-block-${Date.now()}`, {
          type: "basic",
          iconUrl: chrome.runtime.getURL("icons/icon128.png"),
          title: "PromptGuard-AI Blocked Malicious Download",
          message: `${ctx.fileName} (Risk: ${riskPct}%) — Blocked due to: ${primaryReason}`,
          priority: 2,
        });
      }
    } catch {}
  } else {
    updateToolbarBadge("ALLOW");
    if (downloadOkBadgeResetTimer) clearTimeout(downloadOkBadgeResetTimer);
    downloadOkBadgeResetTimer = setTimeout(() => {
      try {
        chrome.action.getBadgeText({}, (currentText) => {
          if (currentText === "OK") updateToolbarBadge("");
        });
      } catch {}
    }, 6000);
  }

  const downloadScanEntry = {
    scan_id: report.scan_id || "",
    filename: report.filename || ctx.fileName,
    file_size_bytes: report.file_size_bytes || ctx.fileSize || 0,
    detected_mime: report.detected_mime || "application/octet-stream",
    sha256: report.sha256 || "",
    verdict: shouldBlock ? "BLOCK" : verdict,
    decision: report.decision || verdict,
    safe_to_open: report.safe_to_open || (shouldBlock ? "DO_NOT_OPEN" : "SAFE_TO_OPEN"),
    risk_score: riskPct,
    overall_risk_score: report.overall_risk_score || riskPct / 100,
    severity: report.severity || "NONE",
    verdict_summary: primaryReason,
    vector_scores: report.threat_breakdown || report.vector_scores || {},
    pillar_status: report.pillar_status || {},
    outside_forensics: {
      double_extension_detected: Boolean(report.outside_forensics && report.outside_forensics.double_extension_detected),
      has_eof_overlay: Boolean(report.outside_forensics && report.outside_forensics.has_eof_overlay),
      eof_overlay_bytes: (report.outside_forensics && report.outside_forensics.eof_overlay_bytes) || 0,
    },
    extracted_urls_count: Array.isArray(report.extracted_urls) ? report.extracted_urls.length : 0,
    top_findings: topFindings,
    source_url: ctx.sourceUrl || "",
    policy_mode: policyMode,
    api_base_url: ctx.apiBaseUrl,
    blocked: shouldBlock,
    blocked_deleted: Boolean(shouldBlock && !ctx.isManual),
    is_manual: Boolean(ctx.isManual),
    offline: false,
    timestamp: new Date().toISOString(),
  };

  await recordDownloadScanEntry(downloadScanEntry);
  return { ok: true, entry: downloadScanEntry, report };
}

async function scanDownloadedItem(item) {
  const storage = await chrome.storage.local.get([
    "apiEndpoint",
    "apiKey",
    "downloadGuardEnabled",
    "downloadPolicyMode",
  ]);
  const enabled = storage.downloadGuardEnabled !== undefined ? storage.downloadGuardEnabled : true;
  if (!enabled) return;

  const baseUrl = getApiBaseUrl(storage.apiEndpoint);
  if (isSelfOriginDownload(item, baseUrl)) {
    return;
  }

  const fileName = getDownloadDisplayName(item);
  const policyMode = storage.downloadPolicyMode || "strict";
  const apiKey = (storage.apiKey || "").trim();
  const candidates = getCandidateBaseUrls(storage.apiEndpoint);
  const isLocal = isLocalhostUrl(baseUrl);
  const sourceUrl = item.finalUrl || item.url || "";

  updateToolbarBadge("dl_scan");

  let scanRes = null;
  if (isLocal && item.filename) {
    scanRes = await postLocalDownloadScan(
      candidates,
      { local_path: item.filename, source_url: sourceUrl, policy_mode: policyMode },
      apiKey
    );
  }

  if (!scanRes || !scanRes.ok) {
    const blob = await acquireBlobForDownload(item);
    if (blob) {
      scanRes = await postMultipartScan(candidates, blob, fileName, policyMode, sourceUrl, apiKey);
    }
  }

  if (scanRes && scanRes.ok && scanRes.report) {
    await processDownloadVerdict(scanRes.report, {
      itemId: item.id,
      fileName,
      fileSize: item.fileSize || 0,
      sourceUrl,
      policyMode,
      apiBaseUrl: scanRes.baseUrl || baseUrl,
      isManual: false,
    });
    return;
  }

  updateToolbarBadge("dl_err");
  await recordDownloadScanEntry({
    scan_id: "",
    filename: fileName,
    file_size_bytes: item.fileSize || 0,
    detected_mime: item.mime || "unknown",
    verdict: "OFFLINE",
    decision: "UNSCANNED",
    safe_to_open: "CAUTION_REVIEW",
    risk_score: 0,
    severity: "UNKNOWN",
    verdict_summary: "Backend Offline — Start PromptGuard-AI server to scan downloads",
    vector_scores: {},
    top_findings: [],
    source_url: sourceUrl,
    policy_mode: policyMode,
    api_base_url: baseUrl,
    blocked: false,
    blocked_deleted: false,
    is_manual: false,
    offline: true,
    error_detail: (scanRes && scanRes.error) || "Server unreachable",
    timestamp: new Date().toISOString(),
  });
}

async function handleManualFileScan(message) {
  const storage = await chrome.storage.local.get(["apiEndpoint", "apiKey", "downloadPolicyMode"]);
  const baseUrl = getApiBaseUrl(storage.apiEndpoint);
  const candidates = getCandidateBaseUrls(storage.apiEndpoint);
  const apiKey = (storage.apiKey || "").trim();
  const policyMode = message.policyMode || storage.downloadPolicyMode || "strict";
  const fileName = message.filename || "manual_upload";
  const mimeType = message.mimeType || "application/octet-stream";

  if (!message.bytesBase64 || typeof message.bytesBase64 !== "string") {
    return { ok: false, error: "Empty or missing file bytes." };
  }

  updateToolbarBadge("dl_scan");
  try {
    const binaryStr = atob(message.bytesBase64);
    const byteArr = new Uint8Array(binaryStr.length);
    for (let i = 0; i < binaryStr.length; i++) {
      byteArr[i] = binaryStr.charCodeAt(i);
    }
    const blob = new Blob([byteArr], { type: mimeType });
    const scanRes = await postMultipartScan(
      candidates,
      blob,
      fileName,
      policyMode,
      "manual_extension_upload",
      apiKey
    );

    if (scanRes && scanRes.ok && scanRes.report) {
      return await processDownloadVerdict(scanRes.report, {
        fileName,
        fileSize: byteArr.length,
        sourceUrl: "Manual Extension Scan",
        policyMode,
        apiBaseUrl: scanRes.baseUrl || baseUrl,
        isManual: true,
      });
    }

    updateToolbarBadge("dl_err");
    const errEntry = {
      scan_id: "",
      filename: fileName,
      file_size_bytes: byteArr.length,
      detected_mime: mimeType,
      verdict: "OFFLINE",
      decision: "UNSCANNED",
      risk_score: 0,
      verdict_summary: "Backend Offline — Start PromptGuard-AI server to scan downloads",
      vector_scores: {},
      top_findings: [],
      source_url: "Manual Extension Scan",
      policy_mode: policyMode,
      api_base_url: baseUrl,
      blocked: false,
      blocked_deleted: false,
      is_manual: true,
      offline: true,
      error_detail: (scanRes && scanRes.error) || "Server unreachable",
      timestamp: new Date().toISOString(),
    };
    await recordDownloadScanEntry(errEntry);
    return { ok: false, error: errEntry.verdict_summary, entry: errEntry };
  } catch (err) {
    updateToolbarBadge("dl_err");
    return { ok: false, error: err.message || "Manual file scan failed." };
  }
}

if (chrome.downloads && chrome.downloads.onChanged) {
  chrome.downloads.onChanged.addListener(async (delta) => {
    if (!delta || !delta.state || delta.state.current !== "complete") {
      return;
    }
    const now = Date.now();
    for (const [k, ts] of processedDownloadTimestamps.entries()) {
      if (now - ts > 60000) processedDownloadTimestamps.delete(k);
    }
    if (activeDownloadIds.has(delta.id) || processedDownloadTimestamps.has(delta.id)) {
      return;
    }
    activeDownloadIds.add(delta.id);
    processedDownloadTimestamps.set(delta.id, now);
    try {
      const items = await chrome.downloads.search({ id: delta.id });
      if (items && items[0]) {
        await scanDownloadedItem(items[0]);
      }
    } finally {
      activeDownloadIds.delete(delta.id);
    }
  });
}

// Global runtime message router
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  switch (message.type) {
    case "PING":
      sendResponse({ status: "ok", timestamp: Date.now() });
      return false;

    case "CHECK_HEALTH":
      checkBackendHealth(message.endpoint).then(sendResponse);
      return true;

    case "TEST_CONNECTION":
      handleTestConnection(message.endpoint, message.apiKey).then(sendResponse);
      return true;

    case "SCAN_PROMPT":
      handleScanPrompt(message).then(sendResponse);
      return true;

    case "SCAN_MANUAL_FILE":
      handleManualFileScan(message).then(sendResponse);
      return true;

    case "UPDATE_BADGE":
      updateToolbarBadge(message.state);
      sendResponse({ ok: true });
      return false;

    case "CLEAR_HISTORY":
      chrome.storage.local.set({ recentEvents: [] }).then(() => {
        sendResponse({ ok: true });
      });
      return true;

    case "CLEAR_DOWNLOAD_HISTORY":
      chrome.storage.local
        .set({
          recentDownloadScans: [],
          activeDownloadReport: null,
          downloadScannedCount: 0,
          downloadBlockedCount: 0,
          downloadAllowedCount: 0,
        })
        .then(() => {
          sendResponse({ ok: true });
        });
      return true;

    case "RESET_COUNTERS":
      chrome.storage.local
        .set({
          scannedCount: 0,
          blockedCount: 0,
          sanitizedCount: 0,
          allowedCount: 0,
          downloadScannedCount: 0,
          downloadBlockedCount: 0,
          downloadAllowedCount: 0,
        })
        .then(() => {
          sendResponse({ ok: true });
        });
      return true;

    case "OPEN_OPTIONS":
      if (chrome.runtime.openOptionsPage) {
        chrome.runtime.openOptionsPage();
      }
      sendResponse({ ok: true });
      return false;

    default:
      return false;
  }
});
