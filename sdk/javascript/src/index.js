/**
 * PromptGuard-AI Official JavaScript & TypeScript SDK
 * Zero runtime dependencies (uses native fetch and Web Crypto / Node crypto)
 */
"use strict";

class PromptGuardError extends Error {
  constructor(message, statusCode = null, errorCode = null) {
    super(message);
    this.name = "PromptGuardError";
    this.statusCode = statusCode;
    this.errorCode = errorCode;
  }
}

class PromptGuardRateLimitError extends PromptGuardError {
  constructor(message, retryAfter = 60) {
    super(message, 429, "rate_limit_exceeded");
    this.name = "PromptGuardRateLimitError";
    this.retryAfter = retryAfter;
  }
}

class PromptGuardAutoBlockedError extends PromptGuardError {
  constructor(message, reason = null) {
    super(message, 403, "key_auto_blocked");
    this.name = "PromptGuardAutoBlockedError";
    this.reason = reason;
  }
}

class PromptGuardClient {
  constructor(options = {}) {
    const apiKey = typeof options === "string" ? options : options.apiKey;
    if (!apiKey || typeof apiKey !== "string") {
      throw new Error("PromptGuardClient: apiKey must be a non-empty string.");
    }
    this.apiKey = apiKey.trim();
    this.baseUrl = (options.baseUrl || "http://localhost:8000").replace(/\/+$/, "");
    this.timeout = options.timeout || 10000;
  }

  async scan(prompt, options = {}) {
    if (!prompt || typeof prompt !== "string") {
      throw new Error("PromptGuardClient.scan: prompt must be a non-empty string.");
    }

    const url = `${this.baseUrl}/api/v1/scan`;
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    const timer = controller ? setTimeout(() => controller.abort(), this.timeout) : null;

    try {
      const response = await fetch(url, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${this.apiKey}`,
          "Content-Type": "application/json",
          "User-Agent": "PromptGuard-JS-SDK/2.0",
        },
        body: JSON.stringify({
          prompt: prompt,
          session_id: options.sessionId || null,
          metadata: options.metadata || {},
        }),
        signal: controller ? controller.signal : undefined,
      });

      const data = await response.json().catch(() => ({}));

      if (!response.ok) {
        if (response.status === 429) {
          throw new PromptGuardRateLimitError(
            data.error || "Rate limit exceeded",
            parseInt(data.retry_after || response.headers.get("Retry-After") || "60", 10)
          );
        } else if (response.status === 403 && data.code === "key_auto_blocked") {
          throw new PromptGuardAutoBlockedError(data.error || "API key auto-blocked", data.reason);
        } else {
          throw new PromptGuardError(
            data.error || response.statusText,
            response.status,
            data.code
          );
        }
      }

      return {
        scanId: data.scan_id,
        action: data.action,
        riskScore: data.risk_score,
        severity: data.severity,
        threatCategory: data.threat_category,
        reasons: data.reasons || [],
        latencyMs: data.latency_ms,
        timestamp: data.timestamp,
        isBlocked: data.action === "BLOCK",
        isFlagged: data.action === "BLOCK" || data.action === "REVIEW",
      };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  async isInjection(prompt) {
    const res = await this.scan(prompt);
    return res.isBlocked;
  }
}

/**
 * Verify PromptGuard webhook signature in Node.js environments.
 */
function verifyWebhookSignature(payload, signatureHeader, secret, maxDriftSeconds = 300) {
  if (!signatureHeader || !secret) return false;

  try {
    const crypto = require("crypto");
    const parts = {};
    signatureHeader.split(",").forEach((item) => {
      const idx = item.indexOf("=");
      if (idx !== -1) {
        parts[item.slice(0, idx).trim()] = item.slice(idx + 1).trim();
      }
    });

    const timestamp = parseInt(parts.t, 10);
    const v1 = parts.v1;
    if (isNaN(timestamp) || !v1) return false;

    const now = Math.floor(Date.now() / 1000);
    if (Math.abs(now - timestamp) > maxDriftSeconds) return false;

    const payloadStr = typeof payload === "string" ? payload : payload.toString("utf-8");
    const hmac = crypto.createHmac("sha256", secret);
    hmac.update(`${timestamp}.${payloadStr}`);
    const expectedSig = hmac.digest("hex");

    return crypto.timingSafeEqual(Buffer.from(expectedSig), Buffer.from(v1));
  } catch {
    return false;
  }
}

module.exports = {
  PromptGuardClient,
  PromptGuardError,
  PromptGuardRateLimitError,
  PromptGuardAutoBlockedError,
  verifyWebhookSignature,
};
