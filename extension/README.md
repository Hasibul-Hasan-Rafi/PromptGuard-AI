# PromptGuard AI — Chrome Extension (Manifest V3)

Real-time browser security extension intercepting prompt injections, jailbreaks, and indirect injection threats on major LLM web applications (ChatGPT, Claude, and Gemini) using PromptGuard-AI's active defense engine.

---

## 1. Security & Compliance Highlights

- **Manifest V3 Strict Architecture:** Uses a non-persistent background service worker (`background.js`) with zero remote code execution, zero `eval`, zero `new Function`, and zero inline scripts.
- **Strict DOM Security (Zero-DOM-XSS):** Exclusively uses DOM APIs (`document.createElement`, `textContent`, `replaceChildren`). Strictly **zero** `.innerHTML`, `.outerHTML`, or `insertAdjacentHTML` across the entire codebase.
- **Isolated Shadow DOM UI:** All injected status badges, alert modals, and block cards are encapsulated within a dedicated Shadow DOM root (`#promptguard-extension-root`), preventing host page CSS collisions.
- **Privacy First (Zero Prompt Persistence):** Raw prompts and payload texts are **never** persisted in browser storage (`chrome.storage.local`) or logs. Only safe metadata (timestamp, hostname, verdict action, risk score, severity, matched rules) is recorded for session metrics.
- **Fail-Safe Policy Enforcement:**
  - **Warn Mode (Monitor & Pass-Through — Default):** Displays a non-intrusive warning notice but permits user submission if the backend is temporarily offline or unconfigured.
  - **Strict Mode (Fail-Closed — Opt-In):** If the PromptGuard backend is unreachable, unconfigured, or times out, prompt submission is safely blocked to protect enterprise data.
- **Debounced Real-Time Typing Scanner (Opt-In):** Analyzes drafts as you type with a minimum 10-character threshold and ≥ 800ms debounce. Automatically cancels superseded in-flight requests using `AbortController` and never disrupts keystrokes.
- **Context Menu Integration:** Highlight any text on any page, right-click, and select **"Scan selection for prompt injection"** for on-demand analysis.

---

## 2. Installation & Developer Setup

1. Open Google Chrome or any Chromium-based browser (Edge, Brave, Arc).
2. Navigate to `chrome://extensions/`.
3. Enable **Developer mode** using the toggle switch in the upper-right corner.
4. Click **Load unpacked** and select the `/extension/` directory of this repository:
   ```
   F:\PromptGuard-AI\extension
   ```
5. Click the PromptGuard AI icon in your browser toolbar to open the popup.
6. Click **⚙️ Settings** (or right-click the icon and choose **Options**) to configure your API endpoint and Developer API Key.

---

## 3. Configuration & Production Permissions

- **API Scan Endpoint:** Defaults to `http://127.0.0.1:8000/api/v1/scan` for local development.
- **Developer API Key:** Generate a test or live API key (`pg_live_...` or `pg_test_...`) in the [PromptGuard Developer Portal](http://127.0.0.1:8000/dashboard/developer).
- **Enforcement Mode:** Choose between **Warn Mode** (default monitor) and **Strict Mode** (opt-in fail-closed).
- **Custom Production HTTPS URLs:** When connecting to a custom remote PromptGuard deployment, the options page dynamically requests single-origin host permission (`chrome.permissions.request({ origins: ["https://api.yourcompany.com/*"] })`) via user gesture. Insecure `http://` URLs are strictly rejected for non-localhost endpoints.
- **Backend CORS Setting:** For production environments, configure `PROMPTGUARD_CORS_ORIGIN_REGEX=^chrome-extension://<YOUR_EXTENSION_ID>$` on the server. Never use wildcard `*` with credentials.

---

## 4. Supported Platforms & Resilient Interception Mechanics

| Platform | Domain Match | Target Editor Fallbacks | Action on Threat |
| :--- | :--- | :--- | :--- |
| **ChatGPT** | `chatgpt.com`, `chat.openai.com` | `#prompt-textarea`, `textarea[data-id="root"]`, `div#prompt-textarea[contenteditable="true"]`, `main form textarea` | Intercepts Enter/Send; blocks attack or applies sanitized candidate |
| **Claude** | `claude.ai` | `div[contenteditable="true"].ProseMirror`, `div[contenteditable="true"][aria-label*="Write"]`, `div[data-placeholder*="Reply"]` | Intercepts ProseMirror dispatch; preserves rich-text state |
| **Gemini** | `gemini.google.com` | `rich-textarea [contenteditable="true"]`, `div.input-area [contenteditable="true"]`, `rich-textarea textarea` | Intercepts custom element dispatch; halts submission on threat |

### Known Limitations
- Voice dictation / microphone mode inputs that bypass standard DOM editor fields are safely not intercepted.
- Embedded third-party canvas chat interfaces without accessible DOM input elements operate in pass-through mode without breaking host page execution.

---

## 5. Packaging & Chrome Web Store Submission

### Step 1: Build Production ZIP Archive
Run the automated packaging utility from the repository root:
```bash
python extension/build_zip.py
```
This produces a clean, validated `promptguard-extension.zip` containing all manifest assets while omitting developer build scripts and cache files.

### Step 2: Chrome Web Store Submission
1. Log in to the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).
2. Click **New Item** and upload `extension/promptguard-extension.zip`.
3. In the store listing, set:
   - **Category:** Developer Tools / Security
   - **Privacy Policy URL:** Point to your hosted `PRIVACY.md`
   - **Single Purpose Description:** "Real-time enterprise shield against prompt injection, jailbreaking, and indirect attacks on LLM web apps."
   - **Permissions Justification:**
     - `storage`: Preserves user preferences, API keys, and session detection statistics locally.
     - `contextMenus`: Enables users to highlight text and trigger an on-demand prompt injection scan.
     - `host_permissions`: Strictly scoped to ChatGPT, Claude, Gemini, and the configured PromptGuard API endpoint.
4. Submit for review.

---

## 6. File Structure

```
extension/
├── manifest.json       # Manifest V3 configuration with least-privilege permissions
├── background.js       # Background service worker & API broker (context menus, badges)
├── content.js          # Modular content script with Shadow DOM injection & debounced typing
├── content.css         # Host container styles
├── popup.html          # Extension popup UI
├── popup.css           # Enterprise dark theme popup styles
├── popup.js            # Reactive popup controller (metrics & health probe)
├── options.html        # Options & configuration page
├── options.css         # Options styling
├── options.js          # Settings controller, runtime origin permission & health tester
├── build_zip.py        # Automated production zip packaging utility
├── PRIVACY.md          # Zero-tracking and prompt privacy guarantee
├── icons/              # Multi-resolution icons (16, 32, 48, 128, SVG)
└── README.md           # Documentation & Web Store submission guide
```
