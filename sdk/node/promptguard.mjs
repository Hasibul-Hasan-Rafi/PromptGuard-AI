/**
 * PromptGuard-AI — Enterprise Node.js / JavaScript Client SDK & Express Middleware.
 * Version: 2.0.0 (Production Release)
 * Zero external dependencies (uses standard Node.js crypto and native fetch).
 */
import crypto from "node:crypto";

export class PromptGuardError extends Error {
  constructor(message, status = 500, data = null) {
    super(message);
    this.name = "PromptGuardError";
    this.status = status;
    this.data = data;
  }
}

export class PromptGuardClient {
  /**
   * @param {Object} options
   * @param {string} options.apiKey - Customer API key (pg_live_...)
   * @param {string} [options.endpoint] - PromptGuard service URL
   * @param {string} [options.defaultMode] - "strict" | "sanitize" | "monitor"
   * @param {number} [options.timeout] - Milliseconds timeout
   * @param {boolean} [options.failOpen] - Allow on network failure
   */
  constructor({ apiKey, endpoint = "http://localhost:8000", defaultMode = "strict", timeout = 5000, failOpen = false } = {}) {
    if (!apiKey) {
      throw new Error("[PromptGuard] apiKey is required.");
    }
    this.apiKey = apiKey.trim();
    this.endpoint = endpoint.replace(/\/+$/, "");
    this.defaultMode = defaultMode;
    this.timeout = timeout;
    this.failOpen = failOpen;
  }

  async _post(path, body) {
    const url = `${this.endpoint}${path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);

    try {
      const resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": this.apiKey,
          "Authorization": `Bearer ${this.apiKey}`,
          "User-Agent": "PromptGuard-Node-SDK/2.0.0",
        },
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      clearTimeout(timer);

      if (!resp.ok) {
        const errJson = await resp.json().catch(() => ({}));
        if (this.failOpen) {
          return {
            allowed: true,
            decision: "ALLOW",
            safe_prompt: body.prompt || body.response_text,
            threat_category: "FAIL_OPEN_FALLBACK",
            signals: [`Firewall HTTP ${resp.status} fallback`],
          };
        }
        throw new PromptGuardError(errJson.error || `HTTP ${resp.status}`, resp.status, errJson);
      }

      return await resp.json();
    } catch (err) {
      clearTimeout(timer);
      if (this.failOpen) {
        return {
          allowed: true,
          decision: "ALLOW",
          safe_prompt: body.prompt || body.response_text,
          threat_category: "FAIL_OPEN_FALLBACK",
          signals: [err.message],
        };
      }
      throw new PromptGuardError(err.message, 503);
    }
  }

  /**
   * Inspect and protect user prompt against injections.
   * @param {string} prompt
   * @param {Object} [options]
   */
  async defend(prompt, options = {}) {
    return await this._post("/api/v1/defend", {
      prompt,
      mode: options.mode || this.defaultMode,
      threshold: options.threshold,
      app_id: options.appId,
      source_ip: options.sourceIp,
      metadata: options.metadata || {},
    });
  }

  /**
   * Inspect multiple prompts in batch.
   * @param {Array<{id: string, prompt: string}>} items
   * @param {Object} [options]
   */
  async defendBatch(items, options = {}) {
    return await this._post("/api/v1/defend/batch", {
      items,
      mode: options.mode || this.defaultMode,
    });
  }

  /**
   * Scan outgoing AI response for sensitive leaks and XSS before showing to user.
   * @param {string} responseText
   * @param {Object} [options]
   */
  async defendOutput(responseText, options = {}) {
    return await this._post("/api/v1/defend/output", {
      response_text: responseText,
      mode: options.mode || this.defaultMode,
      redact_pii: options.redactPii !== false,
      metadata: options.metadata || {},
    });
  }

  /**
   * Verify HMAC-SHA256 signature on incoming PromptGuard webhook.
   * @param {string} signingSecret
   * @param {string} payloadJson
   * @param {string} sigHeader
   * @param {number} [maxDriftSeconds]
   */
  static verifyWebhookSignature(signingSecret, payloadJson, sigHeader, maxDriftSeconds = 300) {
    if (!signingSecret || !payloadJson || !sigHeader) return false;
    try {
      const parts = Object.fromEntries(
        sigHeader.split(",").map((item) => item.split("=", 2))
      );
      const ts = parseInt(parts.t, 10);
      const v1Sig = parts.v1;
      if (!ts || !v1Sig) return false;

      const now = Math.floor(Date.now() / 1000);
      if (Math.abs(now - ts) > maxDriftSeconds) return false;

      const expected = crypto
        .createHmac("sha256", signingSecret)
        .update(`${ts}.${payloadJson}`)
        .digest("hex");

      return crypto.timingSafeEqual(Buffer.from(v1Sig), Buffer.from(expected));
    } catch {
      return false;
    }
  }

  /**
   * Create Express.js middleware that intercepts request JSON bodies.
   */
  createExpressMiddleware(options = {}) {
    const promptField = options.promptField || "prompt";
    return async (req, res, next) => {
      const text = req.body && req.body[promptField];
      if (!text || typeof text !== "string") {
        return next();
      }

      try {
        const decision = await this.defend(text, {
          sourceIp: req.ip,
          mode: options.mode || this.defaultMode,
        });

        if (!decision.allowed) {
          return res.status(403).json({
            error: "Prompt blocked by PromptGuard Firewall.",
            signals: decision.signals,
            threat_category: decision.threat_category,
          });
        }

        if (decision.decision === "SANITIZE" && decision.safe_prompt) {
          req.body[promptField] = decision.safe_prompt;
        }

        req.promptGuard = decision;
        next();
      } catch (err) {
        if (this.failOpen) {
          return next();
        }
        res.status(503).json({ error: "PromptGuard firewall unavailable." });
      }
    };
  }
}
