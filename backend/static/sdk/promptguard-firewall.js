/**
 * PromptGuard-AI — Enterprise Client-Side Browser Firewall SDK
 * Version: 2.0.0 (Production Release)
 * Zero dependencies, strict CSP compliant (zero innerHTML/eval).
 */
"use strict";

(function (global) {
  const DEFAULT_ENDPOINT = "http://localhost:8000";
  const DEFAULT_TIMEOUT_MS = 5000;

  class PromptGuardFirewallClient {
    constructor() {
      this.endpoint = DEFAULT_ENDPOINT;
      this.apiKey = null;
      this.mode = "strict"; // "strict" | "sanitize" | "monitor"
      this.failOpen = false;
      this.onThreat = null;
      this.timeoutMs = DEFAULT_TIMEOUT_MS;
      this._initialized = false;
    }

    /**
     * Initialize PromptGuard Firewall with customer credentials and policy.
     * @param {Object} config
     * @param {string} config.apiKey - Customer API key (e.g. pg_live_...)
     * @param {string} [config.endpoint] - Custom backend URL or proxy
     * @param {string} [config.mode] - "strict" | "sanitize" | "monitor"
     * @param {boolean} [config.failOpen] - Allow traffic on network failure
     * @param {Function} [config.onThreat] - Callback invoked when a threat is flagged
     * @param {number} [config.timeout] - Milliseconds before request abort
     */
    init(config = {}) {
      if (!config.apiKey) {
        console.warn("[PromptGuard] Initialized without apiKey. Pass apiKey to enable real-time protection.");
      }
      this.apiKey = config.apiKey || null;
      this.endpoint = (config.endpoint || DEFAULT_ENDPOINT).replace(/\/+$/, "");
      this.mode = config.mode || "strict";
      this.failOpen = Boolean(config.failOpen);
      this.onThreat = typeof config.onThreat === "function" ? config.onThreat : null;
      this.timeoutMs = Number(config.timeout) || DEFAULT_TIMEOUT_MS;
      this._initialized = true;
      return this;
    }

    /**
     * Inspect an incoming user prompt through the PromptGuard Input Firewall.
     * @param {string} prompt - Raw user prompt
     * @param {Object} [options] - Per-call overrides
     * @returns {Promise<Object>} Firewall decision object
     */
    async defend(prompt, options = {}) {
      const startMs = Date.now();
      const mode = options.mode || this.mode;
      const targetEndpoint = `${this.endpoint}/api/v1/defend`;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), options.timeout || this.timeoutMs);

      const headers = {
        "Content-Type": "application/json",
      };
      if (this.apiKey) {
        headers["X-API-Key"] = this.apiKey;
        headers["Authorization"] = `Bearer ${this.apiKey}`;
      }

      try {
        const response = await fetch(targetEndpoint, {
          method: "POST",
          headers: headers,
          body: JSON.stringify({
            prompt: prompt,
            mode: mode,
            metadata: options.metadata || {},
          }),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (!response.ok) {
          if (response.status === 413) {
            return {
              allowed: false,
              decision: "BLOCK",
              http_status_hint: 413,
              risk_score: 1.0,
              severity: "CRITICAL",
              threat_category: "PAYLOAD_TOO_LARGE",
              safe_prompt: null,
              original_prompt: prompt,
              signals: ["Prompt payload exceeds 64KB firewall ceiling."],
              latency_ms: Date.now() - startMs,
            };
          }
          if (response.status === 403 || response.status === 401) {
            const errJson = await response.json().catch(() => ({}));
            return {
              allowed: false,
              decision: "BLOCK",
              http_status_hint: response.status,
              risk_score: 1.0,
              severity: "CRITICAL",
              threat_category: errJson.code || "AUTH_REJECTED",
              safe_prompt: null,
              original_prompt: prompt,
              signals: [errJson.error || "Authentication or authorization failure."],
              latency_ms: Date.now() - startMs,
            };
          }
          throw new Error(`PromptGuard endpoint returned HTTP ${response.status}`);
        }

        const data = await response.json();
        if (!data.allowed && this.onThreat) {
          try {
            this.onThreat(data);
          } catch (cbErr) {
            console.error("[PromptGuard] onThreat callback error:", cbErr);
          }
        }
        return data;
      } catch (err) {
        clearTimeout(timer);
        const elapsed = Date.now() - startMs;
        if (this.failOpen) {
          console.warn("[PromptGuard] Request failed; failOpen active. Allowing traffic.", err.message);
          return {
            allowed: true,
            decision: "ALLOW",
            http_status_hint: 200,
            risk_score: 0.0,
            severity: "LOW",
            threat_category: "FAIL_OPEN_FALLBACK",
            safe_prompt: prompt,
            original_prompt: prompt,
            signals: [`Firewall connection fallback: ${err.message}`],
            latency_ms: elapsed,
          };
        } else {
          console.error("[PromptGuard] Firewall blocked request on fail-closed network error:", err.message);
          return {
            allowed: false,
            decision: "BLOCK",
            http_status_hint: 503,
            risk_score: 1.0,
            severity: "HIGH",
            threat_category: "FIREWALL_UNREACHABLE",
            safe_prompt: null,
            original_prompt: prompt,
            signals: [`Firewall connection failed: ${err.message}`],
            latency_ms: elapsed,
          };
        }
      }
    }

    /**
     * Inspect outgoing LLM text BEFORE showing to end-users (secrets, PII, XSS).
     * @param {string} responseText - Model response text
     * @param {Object} [options]
     * @returns {Promise<Object>}
     */
    async defendOutput(responseText, options = {}) {
      const startMs = Date.now();
      const mode = options.mode || this.mode;
      const targetEndpoint = `${this.endpoint}/api/v1/defend/output`;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), options.timeout || this.timeoutMs);

      const headers = {
        "Content-Type": "application/json",
      };
      if (this.apiKey) {
        headers["X-API-Key"] = this.apiKey;
        headers["Authorization"] = `Bearer ${this.apiKey}`;
      }

      try {
        const response = await fetch(targetEndpoint, {
          method: "POST",
          headers: headers,
          body: JSON.stringify({
            response_text: responseText,
            mode: mode,
            redact_pii: options.redact_pii !== false,
            metadata: options.metadata || {},
          }),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (!response.ok) {
          throw new Error(`Output guardrail HTTP ${response.status}`);
        }
        return await response.json();
      } catch (err) {
        clearTimeout(timer);
        const elapsed = Date.now() - startMs;
        if (this.failOpen) {
          return {
            allowed: true,
            decision: "ALLOW",
            safe_output: responseText,
            findings: [],
            redactions_count: 0,
            latency_ms: elapsed,
          };
        } else {
          return {
            allowed: false,
            decision: "BLOCK",
            safe_output: null,
            findings: [{ type: "NETWORK_ERROR", description: err.message }],
            redactions_count: 0,
            latency_ms: elapsed,
          };
        }
      }
    }

    /**
     * Automatically intercept an HTML form or chat input widget.
     * @param {string|HTMLFormElement} formSelector
     * @param {string|HTMLInputElement|HTMLTextAreaElement} inputSelector
     * @param {Object} [options]
     */
    protectForm(formSelector, inputSelector, options = {}) {
      const form = typeof formSelector === "string" ? document.querySelector(formSelector) : formSelector;
      const input = typeof inputSelector === "string" ? document.querySelector(inputSelector) : inputSelector;
      if (!form || !input) {
        console.warn("[PromptGuard] protectForm: form or input element not found.");
        return;
      }

      let isBypassing = false;

      form.addEventListener("submit", async (evt) => {
        if (isBypassing) return;
        evt.preventDefault();

        const userText = input.value || "";
        const decision = await this.defend(userText, options);

        if (!decision.allowed) {
          if (typeof options.onBlock === "function") {
            options.onBlock(decision);
          } else {
            window.alert(`[PromptGuard Alert] Your message was blocked by security policy.\nReason: ${decision.signals.join(", ")}`);
          }
          return;
        }

        if (decision.decision === "SANITIZE" && decision.safe_prompt) {
          input.value = decision.safe_prompt;
        }

        if (typeof options.onAllowed === "function") {
          options.onAllowed(decision);
        } else {
          isBypassing = true;
          if (typeof form.requestSubmit === "function") {
            form.requestSubmit();
          } else {
            form.submit();
          }
          isBypassing = false;
        }
      });
    }
  }

  // Export singleton instance + class definition
  const instance = new PromptGuardFirewallClient();
  instance.PromptGuardFirewallClient = PromptGuardFirewallClient;

  if (typeof module !== "undefined" && module.exports) {
    module.exports = instance;
  } else {
    global.PromptGuardFirewall = instance;
  }
})(typeof window !== "undefined" ? window : globalThis);
