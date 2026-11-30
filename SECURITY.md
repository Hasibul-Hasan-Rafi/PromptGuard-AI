# Security Policy

## Supported Versions

| Version / Branch | Supported | Notes |
| :--- | :---: | :--- |
| `v1.0.x` (`main`) | Yes | Active security fixes, detection updates, and CI verification |
| Feature branches (`feature/*`) | Development | Verified against CI and preflight gates prior to merge |

---

## Security Architecture & Defensive Controls

PromptGuard-AI enforces defense-in-depth across its web dashboard, developer APIs, Chrome extension, and file scanning pipeline:

1. **Strict Content Security Policy (CSP) & DOM-XSS Immunity:**
   - Web dashboard auth/developer/file-scanner modules and the Chrome Manifest V3 extension prohibit `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `eval()`, `new Function()`, inline `style="..."`, and inline event handlers.
   - Verified continuously via `scratch/audit_ui_runtime.py` (`0` CSP issues) and `scripts/prod_preflight.py`.
2. **API Key & Access Governance:**
   - Developer API keys (`pg_live_*` / `pg_test_*`) are hashed with keyed SHA-256 digests (`data/platform.db`) and verified using constant-time `hmac.compare_digest`.
   - Keys support IP/CIDR allowlisting, dynamic per-key CORS origin restriction, scoped permissions (`defend:input`, `defend:output`), tiered token-bucket rate limiting (`free`, `pro`, `enterprise`), and automated blocking on repeated malicious floods.
3. **SSRF-Protected Outbound Webhooks:**
   - Event payloads delivered to customer webhooks are signed with HMAC-SHA256 (`X-PromptGuard-Signature`).
   - Dual-phase DNS/IP resolution blocks private, loopback, link-local, multicast, and cloud metadata ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `::1`, etc.) at both registration and delivery time.
4. **100 MB Streaming Universal File Scanner Safeguards:**
   - Disk-backed streaming intake up to `100 MB` computing `SHA-256`, `MD5`, `SHA-1`, and Shannon entropy without exhausting server RAM.
   - Active defenses against Zip-Bombs (`max 300 entries`, `max 250 MB` decompressed), Zip-Slip directory traversal, XXE payloads, magic-byte/double-extension spoofing, trailing EOF overlays, and protected local filesystem paths on `/api/extension/scan-local-download`.
5. **Cryptographic Governance & Fail-Closed ML Gate:**
   - All 5 baseline model and split files (`models/baseline/*`, `dataset/splits/approved_core/*`) are SHA-256 verified before load.
   - `pipeline.joblib` remains pinned to `UNAPPROVED_RESEARCH_BASELINE` (gate `0.50`) and fails closed without authorized HMAC deployment approval.
6. **Secret & Privacy Hygiene:**
   - `.gitignore` strictly excludes `.env`, `.env.*`, `client_secret*.json`, `data/telemetry.db*`, `data/platform.db*`, and build artifacts.
   - The Chrome MV3 extension processes prompts directly against the configured endpoint and stores zero raw prompt content in `chrome.storage`.

---

## Reporting a Vulnerability

If you discover a security vulnerability, authentication bypass, parser crash, or secret exposure risk, **please do not open a public GitHub issue with exploit details**.

Instead, send an email directly to the maintainer:
- **Contact:** Md. Hasibul Hasan Nadim Rafi (`hasibul2305341086@diu.edu.bd`)
- **Subject Prefix:** `[SECURITY] PromptGuard-AI Vulnerability Report`
- **Include:** Affected component or endpoint, minimal proof-of-concept reproduction steps, impact assessment, and suggested remediation if available.

Reports are acknowledged promptly, triaged in a private branch, verified against the regression and CSP test suites, and released with credit upon fix verification.
