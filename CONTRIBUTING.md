# Contributing to PromptGuard-AI

Thank you for contributing to **PromptGuard-AI**. To maintain enterprise reliability, cryptographic governance, and strict browser security across all workspaces, please adhere to the guidelines below.

---

## Development Workflow

1. **Fork & Branch:** Create a scoped feature or fix branch off `main` (e.g., `feature/<topic>` or `fix/<issue>`).
2. **Respect Protected Governance Assets:**
   - Never alter, retrain, overwrite, or commit changes to any of the 5 SHA-256 protected baseline artifacts (`models/baseline/pipeline.joblib`, `models/baseline/model_manifest.json`, `models/baseline/threshold_policy.json`, `dataset/splits/approved_core/split_manifest.json`, `dataset/splits/approved_core/test.jsonl`) without explicit governance authorization.
   - Preserve the honest `UNAPPROVED_RESEARCH_BASELINE` status and threshold gate (`0.50`).
3. **Strict CSP Compliance (Zero DOM-XSS):**
   - Never introduce `.innerHTML`, `.outerHTML`, `insertAdjacentHTML`, `eval()`, `new Function()`, inline `style="..."` HTML attributes, or inline `onclick="..."` handlers in `backend/static/`, `backend/templates/auth/`, `backend/templates/developer/`, or `extension/`.
   - Construct DOM and SVG elements programmatically via `document.createElement`, `document.createElementNS`, `.textContent`, `classList`, and `addEventListener`.
4. **Secret & Local Database Hygiene:**
   - Never commit `.env`, `.env.production`, `client_secret*.json`, API keys, tokens, or local SQLite database files (`data/telemetry.db*`, `data/platform.db*`).
5. **Chrome Extension Packaging:**
   - Whenever files inside `extension/` are modified, verify syntax with `node --check` and regenerate the distributable archive locally using `python extension/build_zip.py` (do not commit the `.zip` into git; GitHub Releases distributes it automatically on pushes to `main`).

---

## Mandatory 3 Quality Gates (Must Pass Before PR)

Every pull request must pass all three verification gates cleanly with zero failures:

```powershell
# Gate 1: Cryptographic Baseline Hashes & Production Preflight (6/6 PASS)
.venv\Scripts\python.exe scripts/prod_preflight.py

# Gate 2: UI Runtime, FastAPI Route Parity & Strict CSP Audit (0 Issues)
.venv\Scripts\python.exe scratch/audit_ui_runtime.py

# Gate 3: Complete Regression & Security Test Suite (0 Failures / 0 Errors)
.venv\Scripts\python.exe scratch/run_all_tests.py
```

For targeted JavaScript validation when modifying frontend or extension scripts:

```powershell
node --check backend/static/js/file_scanner.js
node --check extension/background.js
node --check extension/popup.js
node --check extension/options.js
```

Pull requests should keep diffs focused, include unit/integration test coverage for new behaviors, and verify `.github/workflows/ci-and-release.yml` passes cleanly.
