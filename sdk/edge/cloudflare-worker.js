/**
 * PromptGuard-AI — Enterprise Cloudflare Worker Edge WAF Adapter
 * Version: 2.0.0 (Production Release)
 *
 * Intercepts incoming LLM chat completions, checks prompt safety via
 * PromptGuard /api/v1/defend at the edge, and proxies clean traffic to origin.
 */

export default {
  async fetch(request, env, ctx) {
    // Only inspect incoming POST requests
    if (request.method !== "POST") {
      return fetch(request);
    }

    const contentType = request.headers.get("content-type") || "";
    if (!contentType.includes("application/json")) {
      return fetch(request);
    }

    const PROMPTGUARD_ENDPOINT = env.PROMPTGUARD_ENDPOINT || "https://firewall.yourcompany.com";
    const PROMPTGUARD_API_KEY = env.PROMPTGUARD_API_KEY;
    const FIREWALL_MODE = env.PROMPTGUARD_MODE || "strict"; // "strict" | "sanitize" | "monitor"
    const UPSTREAM_ORIGIN = env.UPSTREAM_ORIGIN; // e.g. "https://api.openai.com" or your backend

    let bodyJson;
    try {
      bodyJson = await request.json();
    } catch {
      return fetch(request);
    }

    // Extract prompt from common LLM payload schemas (OpenAI / Anthropic / Custom)
    let promptText = "";
    let isChatFormat = false;
    let lastMessageIndex = -1;

    if (Array.isArray(bodyJson.messages) && bodyJson.messages.length > 0) {
      isChatFormat = true;
      lastMessageIndex = bodyJson.messages.length - 1;
      const lastMsg = bodyJson.messages[lastMessageIndex];
      promptText = typeof lastMsg.content === "string" ? lastMsg.content : JSON.stringify(lastMsg.content);
    } else if (typeof bodyJson.prompt === "string") {
      promptText = bodyJson.prompt;
    } else if (typeof bodyJson.input === "string") {
      promptText = bodyJson.input;
    }

    if (!promptText || !promptText.trim()) {
      // Re-create request and pass through
      return fetch(UPSTREAM_ORIGIN ? `${UPSTREAM_ORIGIN}${new URL(request.url).pathname}` : request, {
        method: request.method,
        headers: request.headers,
        body: JSON.stringify(bodyJson),
      });
    }

    // Forward to PromptGuard Firewall
    const clientIp = request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "";
    let firewallDecision;

    try {
      const fgResp = await fetch(`${PROMPTGUARD_ENDPOINT}/api/v1/defend`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-Key": PROMPTGUARD_API_KEY,
          "Authorization": `Bearer ${PROMPTGUARD_API_KEY}`,
          "User-Agent": "PromptGuard-Cloudflare-Worker/2.0.0",
        },
        body: JSON.stringify({
          prompt: promptText,
          mode: FIREWALL_MODE,
          source_ip: clientIp,
          metadata: { edge: "cloudflare-worker", url: request.url },
        }),
      });

      if (!fgResp.ok) {
        if (env.PROMPTGUARD_FAIL_OPEN === "true") {
          firewallDecision = { allowed: true, decision: "ALLOW" };
        } else {
          return new Response(JSON.stringify({
            error: "PromptGuard firewall service unavailable.",
            status: 503,
          }), {
            status: 503,
            headers: { "Content-Type": "application/json" },
          });
        }
      } else {
        firewallDecision = await fgResp.json();
      }
    } catch (err) {
      if (env.PROMPTGUARD_FAIL_OPEN === "true") {
        firewallDecision = { allowed: true, decision: "ALLOW" };
      } else {
        return new Response(JSON.stringify({
          error: "Edge firewall connection failure.",
          detail: err.message,
        }), {
          status: 503,
          headers: { "Content-Type": "application/json" },
        });
      }
    }

    // Handle Firewall Decision
    if (!firewallDecision.allowed) {
      return new Response(JSON.stringify({
        error: "Prompt blocked by PromptGuard Edge Firewall.",
        request_id: firewallDecision.request_id,
        threat_category: firewallDecision.threat_category,
        signals: firewallDecision.signals,
      }), {
        status: 403,
        headers: {
          "Content-Type": "application/json",
          "X-PromptGuard-Decision": "BLOCK",
        },
      });
    }

    // If sanitized, rewrite prompt
    if (firewallDecision.decision === "SANITIZE" && firewallDecision.safe_prompt) {
      if (isChatFormat && lastMessageIndex >= 0) {
        bodyJson.messages[lastMessageIndex].content = firewallDecision.safe_prompt;
      } else if (bodyJson.prompt !== undefined) {
        bodyJson.prompt = firewallDecision.safe_prompt;
      } else if (bodyJson.input !== undefined) {
        bodyJson.input = firewallDecision.safe_prompt;
      }
    }

    // Forward clean/sanitized traffic to upstream origin
    const targetUrl = UPSTREAM_ORIGIN ? `${UPSTREAM_ORIGIN}${new URL(request.url).pathname}` : request.url;
    const upstreamHeaders = new Headers(request.headers);
    upstreamHeaders.set("X-PromptGuard-Edge-Verified", "true");
    if (firewallDecision.request_id) {
      upstreamHeaders.set("X-PromptGuard-Request-Id", firewallDecision.request_id);
    }

    return fetch(targetUrl, {
      method: request.method,
      headers: upstreamHeaders,
      body: JSON.stringify(bodyJson),
    });
  },
};
