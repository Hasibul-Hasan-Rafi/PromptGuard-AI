# PromptGuard AI Extension — Privacy Notice

**Last Updated:** November 19, 2026  
**Commitment:** Zero Raw Prompt Persistence & Zero Tracking

---

## 1. Core Privacy Invariants

The PromptGuard AI browser extension is designed with a **privacy-first, enterprise-grade architecture**:

1. **Zero Prompt Persistence:** Raw user prompts, responses, and conversation payloads are **NEVER saved** to browser local storage (`chrome.storage.local`), session storage, or indexed databases.
2. **Zero Third-Party Telemetry:** We do not embed any third-party analytics, trackers, pixels, external CDNs, or advertising beacons.
3. **Targeted Permissions:** The extension operates with least-privilege host permissions scoped strictly to supported LLM web applications (ChatGPT, Claude, Gemini) and the configured PromptGuard API endpoint. We never request blanket `<all_urls>` access.

---

## 2. What Is Collected & Stored Locally

The extension stores only the minimal settings and safe metadata required for security enforcement in `chrome.storage.local`:

- **API Configuration:** The user's configured PromptGuard scan endpoint and Developer API Key (stored locally for authenticated requests).
- **Enforcement Preferences:** Protection enabled status, enforcement mode (`warn` or `strict`), and typing scan preferences.
- **Session Metrics:** Aggregate numerical counters of total prompts scanned, blocked, sanitized, and allowed during active usage.
- **Recent Threat Event Metadata (Max 50 items):**
  - Timestamp of detection (e.g., `2026-11-19T14:32:00Z`)
  - Target Hostname (e.g., `chatgpt.com`)
  - Verdict Action (e.g., `BLOCK`, `SANITIZE_AND_FORWARD`, `ALLOW`)
  - Calibrated Risk Score & Severity Level (e.g., `0.95`, `CRITICAL`)
  - Threat Category & Matched Rule IDs (e.g., `PG-INJ-001`)
  - Network latency (ms)

> [!NOTE]
> None of the event metadata records contain prompt text, user identity, conversation IDs, or LLM output.

---

## 3. Network Communication

- When a prompt is intercepted or scanned, the prompt text is sent in the request body **directly to your configured PromptGuard-AI API endpoint** (defaulting locally to `http://127.0.0.1:8000/api/v1/scan`).
- Non-localhost endpoints must strictly use secure `https://` encryption.
- No network requests are made to any other destination.

---

## 4. User Controls & Data Purging

Users retain complete control over their local data at all times:
- **Reset Counters:** Zeroes out session metric counts from the extension options page.
- **Clear History:** Purges all safe detection event metadata records from local storage.
- **Uninstall:** Removing the extension instantly wipes all settings and keys stored in `chrome.storage.local`.
