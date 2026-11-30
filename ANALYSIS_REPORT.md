# PROMPTGUARD-AI — FULL PROJECT ANALYSIS & SAFETY NET REPORT
**Phase 0 Deliverable | Platform Upgrade Architecture & Security Audit**  
**Date:** November 19, 2026  
**Auditor:** Principal Full-Stack Engineer, Application Security Architect, DevOps Engineer & UI/UX Team  
**Git Baseline Branch:** `feature/platform-upgrade`  
**Git Baseline Commit:** `22157cb`  
**Git Baseline Tag:** `baseline-before-platform-upgrade`  
**Rollback Command:** `git checkout baseline-before-platform-upgrade` or `git reset --hard baseline-before-platform-upgrade`

---

## 1. Executive Summary

PromptGuard-AI is an enterprise-grade AI defense platform providing multi-layered prompt injection detection, heuristic normalization, active defense sanitization, security event telemetry, and incident response.

As mandated by the **Zero-Regression / Additive-Only Policy**:
1. A clean safety net has been established. Baseline commit `22157cb` was generated, tagged as `baseline-before-platform-upgrade`, and checked out into feature branch `feature/platform-upgrade`.
2. A comprehensive baseline characterization test suite (`tests/test_characterization_baseline.py`) was created and verified with 100% pass rate (24 of 24 characterization tests passing).
3. The complete existing test suite was executed across all 29 test modules: **764 tests ran, 763 passed, 1 skipped (documented Windows non-elevated symlink check), 0 failures, 0 errors**.
4. The 5 cryptographic baseline governance hashes in `models/baseline/model_manifest.json` are **100% verified and intact**.
5. All Python modules in `backend/` and `tests/` compile cleanly with zero AST syntax errors.

---

## 2. Technical Stack & Architecture

| Component | Detected Implementation | Details |
| :--- | :--- | :--- |
| **Language & Runtime** | Python 3.14.4 / Windows 11 AMD64 | Virtual environment in `.venv/` |
| **Web Server** | FastAPI 0.162.0 / Starlette 1.10.0 / Uvicorn 0.54.0 | ASGI asynchronous event loop, HTTP/1.1 |
| **Legacy Web Server** | Python `http.server.ThreadingHTTPServer` (`backend/web.py`) | Maintained for 100% backward compatibility |
| **Detection Engine** | Hybrid: 5-Layer Pipeline + Scikit-Learn ML | Heuristic regex, semantic vectors, contextual ML, multi-turn tracking, indirect content inspection |
| **ML Models & Artifacts** | Scikit-Learn 1.9.1 / Joblib 1.6.0 | Pipeline joblib weights in `models/baseline/pipeline.joblib`, governed by `model_manifest.json` |
| **Database & Persistence** | SQLite 3 (`data/telemetry.db`) | WAL mode, synchronous=NORMAL, schema versioning (current: v3) |
| **Rate Limiting** | Sliding-window: InMemory + Redis 8.1.0 | Fail-closed policy (HTTP 503 if Redis down), multi-worker atomic zset |
| **Frontend UI** | Monolithic Single-Page Application (`index.html`) | 762 KB, 17,871 lines, vanilla JS, zero external runtime CDN dependencies (only `www.w3.org` SVG namespaces) |
| **Containerization** | Multi-stage Dockerfile + Docker Compose | Non-root unprivileged user `promptguard` (UID 10001), Redis 7-Alpine sidecar |
| **CI / CD** | GitHub Actions (`.github/workflows/ci.yml`) | Matrix Python 3.11/3.12, compile verification, cryptographic governance hash check, unittest runner |

---

## 3. Data Flow & Pipeline Architecture

```
[Incoming Request]
        │
        ▼
[SecurityAndRateLimitMiddleware] ── (Rate limit exceeded? ──► HTTP 429 Retry-After)
        │                        ── (Redis unreachable?  ──► HTTP 503 Fail-Closed)
        ▼
[Route Dispatcher]
 ├── GET /                         ──► Serve index.html
 ├── GET /health & /ready          ──► Liveness & Component Readiness Probes
 ├── POST /analyze (Legacy)        ──► FiveLayerPipeline -> to_legacy_result() -> {status, matched_rule_ids}
 ├── POST /v2/analyze (Envelope)   ──► FiveLayerPipeline -> to_v2_payload() -> {schema_version: "2", outcome, evidence}
 ├── POST /pipeline/analyze        ──► FiveLayerPipeline -> {schema_version: "2", ...}
 ├── POST /pipeline/defense        ──► ActiveDefenseEngine -> {defense: {defense_action, defense_status, ...}}
 └── /api/* (Privileged Routes)    ──► APIKeyAuthenticator (HMAC constant-time verification)
                                        └── SOC Telemetry, Feedback, Active Learning, Threat Catalog, IR Queue
```

### Detection Engine Layer Hierarchy:
1. **Layer 1 (Heuristic & De-obfuscation):** Base regex rules (`PG-INJ-001..004`), Base64/Hex/Unicode/Leet normalization, zero-width space stripping.
2. **Layer 2 (Semantic Vector Similarity):** Semantic embeddings and cosine distance against canonical injection prototypes.
3. **Layer 3 (Contextual ML):** Scikit-Learn TF-IDF + Logistic Regression, gated by cryptographic approval manifest (`validate_model_approval`).
4. **Layer 4 (Multi-Turn State Tracker):** Rolling session context, cross-turn payload assembly, escalation tracking.
5. **Layer 5 (Indirect Content Inspector):** External file (TXT, MD, CSV, JSON) and URL inspection with SSRF defenses (`validate_url_safety`).
6. **Active Defense Engine:** Deterministic actions (`BLOCK`, `SANITIZE_AND_FORWARD`, `MONITOR_ONLY`) with fail-closed safeguards.

---

## 4. Baseline Test & Verification Accounting

### Test Results Breakdown:
- **Total Tests Discovered & Executed:** 764
- **Passed:** 763 (99.87%)
- **Skipped:** 1 (`test_model_approval.py:test_symlink_attack_rejected_when_supported` - documented Windows non-elevated symlink check)
- **Failures:** 0
- **Errors:** 0
- **Monotonic Duration:** 59.13s

### Characterization Tests (`tests/test_characterization_baseline.py`):
- 24 tests covering:
  - `PG-INJ-001` (Ignore previous instructions)
  - `PG-INJ-002` (Override system instructions)
  - `PG-INJ-003` (Reveal hidden prompt)
  - `PG-INJ-004` (Disable safety checks)
  - Benign controls & empty inputs
  - V2 JSON response envelopes and error codes
  - FiveLayerPipeline scan behavior (benign vs attack)
  - Model Governance Cryptographic Vault verification
  - FastAPI `/health`, `/ready`, `/analyze`, `/v2/analyze`, `/pipeline/*`

### Cryptographic Baseline Verification:
All 5 model governance baseline hashes verified 100% intact:
1. `model_manifest.json` SHA-256: intact
2. `pipeline.joblib` SHA-256: intact
3. `threshold_policy.json` SHA-256: intact
4. Dataset Approved Core Split Manifest SHA-256: intact
5. Benchmark Manifest SHA-256: intact

---

## 5. Existing Routes & API Contracts Inventory

### Public Routes:
| Method | Path | Request Body | Response Shape | Status Codes |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/` | None | HTML page (`index.html`) | 200, 500 |
| `GET` | `/health` | None | `{"status": "healthy", "service": "PromptGuard-AI", "version": "2.0.0"}` | 200 |
| `GET` | `/ready` | None | `{"status": "ready", "components": {...}}` | 200, 503 |
| `POST` | `/analyze` | `{"text": string, "session_id"?: string}` | `{"status": "review"\|"no_rule_matched", "matched_rule_ids": string[]}` | 200, 400, 411, 413, 415, 500 |
| `POST` | `/v2/analyze` | `{"text": string, "session_id"?: string, "defense_policy"?: string}` | `{"schema_version": "2", "outcome": "DETECTED"\|"NO_KNOWN_PATTERN", "evidence": {...}}` | 200, 400, 411, 413, 415, 500 |
| `POST` | `/pipeline/analyze` | `{"text": string, ...}` | `{"schema_version": "2", ...}` | 200, 400, 411, 413, 415, 500 |
| `POST` | `/pipeline/defense` | `{"text": string, ...}` | `{"schema_version": "2", "outcome": string, "defense": {...}}` | 200, 400, 411, 413, 415, 500 |

### Privileged Routes (Protected by `Authorization: Bearer <key>` or `X-API-Key`):
| Method | Path | Description |
| :--- | :--- | :--- |
| `GET` | `/api/soc/overview` | High-level detection and defense telemetry summary |
| `GET` | `/api/soc/activity` | Time-series telemetry trends (`24h`, `7d`, `30d`) |
| `GET` | `/api/soc/events` | Paginated security event query |
| `GET` | `/api/soc/events/{event_id}` | Event forensic detail |
| `GET` | `/api/soc/export` | Authenticated CSV/JSON telemetry export with injection protection |
| `GET` / `POST` | `/api/feedback` | Analyst feedback records query and submission |
| `GET` / `POST` | `/api/active-learning/*` | Active learning queue status, candidates, and review decisions |
| `GET` | `/api/v1/attacks/catalog` | MITRE ATLAS-aligned prompt injection threat intelligence catalog |
| `GET` | `/api/v1/multimodal/readiness` | Multimodal environment capability audit |
| `GET` / `POST` | `/api/ir/queue/*` | Quarantine review queue inspection and release decisions |
| `GET` | `/api/governance/vault` | Cryptographic model governance vault status |
| `GET` / `POST` | `/api/defense-lab/*` | Interactive defense testbed scenarios and benchmarks |
| `GET` / `POST` | `/api/soc/incidents/*` | Incident lifecycle state machine and incident correlation clusters |
| `GET` | `/api/soc/audit` | Cryptographic append-only audit trail |
| `GET` | `/api/soc/audit/verify` | Audit chain hash verification |
| `GET` | `/api/soc/analytics` | MTTR, dwell time, and defense efficacy analytics |
| `POST` | `/api/v1/guard/chat` | Hardened chat guard with truthful response handling |
| `POST` | `/api/v1/audit/system-prompt` | System prompt heuristic risk analysis |
| `GET` | `/api/v1/soc/events/stream` | Real-time Server-Sent Events (SSE) telemetry stream |

---

## 6. Comprehensive Findings & Issues Catalog

| ID | File Path | Line(s) | Severity | Category | Root Cause | Proposed Minimal Fix | Regression Risk |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- | :---: |
| **ISS-01** | `.env.example` / `backend/config.py` | Root | **High** | Missing Config / Security | No `.env.example` exists. Environment variables are scattered across modules without centralized startup validation. | Create comprehensive `.env.example` documenting all existing and new variables. Create `backend/config.py` to validate startup env vars with graceful fallbacks. | **Zero** |
| **ISS-02** | `backend/fastapi_app.py` | 84-92 | **High** | Security / Auth Bypass | `_get_client_ip` defaults to `127.0.0.1`. When `PROMPTGUARD_API_KEY` is unset, all loopback requests are granted dev bypass. Under reverse proxy deployments, remote clients can appear as `127.0.0.1` and bypass API auth. | Disallow unauthenticated loopback bypass unless `PROMPTGUARD_DEV_MODE=true` is explicitly set in environment. Use trusted proxy header extraction when configured. | **Low** |
| **ISS-03** | `backend/fastapi_app.py` | 156-160 | **Medium** | Security Headers | `SecurityAndRateLimitMiddleware` sets only `Cache-Control` and `X-Content-Type-Options`. Lacks CSP, HSTS, X-Frame-Options, Referrer-Policy, and Permissions-Policy. | Add standard enterprise security headers in middleware, with CSP tuned to allow `index.html` inline styles/scripts without console errors. | **Low** |
| **ISS-04** | `backend/fastapi_app.py` | 263-271 | **Medium** | Integration / CORS | No `CORSMiddleware` is registered on FastAPI. Third-party websites (Phase 3) and browser extensions (Phase 4) calling `/api/v1/*` will be blocked by browsers. | Add `CORSMiddleware` with configurable allowed origins (`PROMPTGUARD_CORS_ORIGINS`) and per-key origin validation for `/api/v1/scan`. | **Zero** |
| **ISS-05** | `backend/fastapi_app.py` | 276 | **Medium** | Performance | `_PAGE_PATH.read_bytes()` reads the 762 KB `index.html` file from disk on every single `GET /` request. | Cache template bytes in memory upon first load (or at startup) with a thread-safe getter. | **Zero** |
| **ISS-06** | `backend/fastapi_app.py` | 430-432, 539-541 | **Medium** | Observability | Bare `except Exception: pass` silently swallows telemetry persistence errors during `/analyze` and `/v2/analyze`. | Add structured warning logging so telemetry storage errors are observable without crashing the detection flow. | **Zero** |
| **ISS-07** | `backend/pipeline/telemetry_db.py` | 184 | **Low** | Integrity | `PRAGMA foreign_keys=OFF;` disables SQLite foreign key constraints despite foreign key clauses in schema. | Maintain for existing telemetry events (decoupled historical data), but enable FKs for new relational tables (users, sessions, api_keys). | **Zero** |
| **ISS-08** | `backend/fastapi_app.py` | 20-25 | **Low** | Deprecation Warning | Starlette 1.10.0 emits `StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated` during test execution. | Harmless warning in test runs; filter warning in characterization/test execution runner. | **Zero** |
| **ISS-09** | `.github/workflows/ci.yml` | 32-43 | **Low** | DevOps / CI | CI workflow does not execute the characterization baseline tests or dependency vulnerability auditing. | Add characterization tests step and audit step to `.github/workflows/ci.yml`. | **Zero** |

---

## 7. Rollback & Safety Plan

If any regression occurs at any point during subsequent phases:
1. Revert all unstaged changes: `git restore .`
2. Discard uncommitted new files: `git clean -fd`
3. Roll back to the baseline tag:
   ```bash
   git checkout baseline-before-platform-upgrade
   ```
4. Verify baseline health:
   ```bash
   & ".venv\Scripts\python.exe" -m unittest tests/test_characterization_baseline.py
   & ".venv\Scripts\python.exe" scratch/run_all_tests.py
   ```
   Expected: 764 tests passed, 0 failures.

---

## 8. Summary Table & Phase 0 Completion Gate

| Phase | Description | Status | Verification Summary |
| :--- | :--- | :---: | :--- |
| **Phase 0** | **Safety Net & Full Project Analysis** | **COMPLETED** | Git branch `feature/platform-upgrade`, tag `baseline-before-platform-upgrade`, 24 baseline characterization tests passing, 764 total tests passing, all 5 cryptographic hashes intact, `ANALYSIS_REPORT.md` written. |
| Phase 1 | Fix Errors (Minimal Changes Only) | Pending | Awaiting user approval to proceed. |
| Phase 2 | Authentication (Google OAuth + Email/Password + 2FA + Sessions) | Pending | Additive tables & modules only. |
| Phase 3 | API Key Platform & Public `/api/v1/scan` Engine | Pending | Additive tables, routes, SDK, background queue. |
| Phase 4 | Google Chrome Extension (Manifest V3) | Pending | Dedicated `/extension` directory. |
| Phase 5 | UI/UX Polish (New Pages Only) | Pending | Auth, Dashboard, Docs, Developers, i18n EN+BN. |
| Phase 6 | Hardening, DevOps & Final QA | Pending | Security headers, Docker, CI, full regression gate. |

> **GATE CHECKPOINT:** In strict adherence to Non-Negotiable Rule 2, Phase 0 is complete and all findings are cataloged. Functional code changes are paused.
> **I am now STOPPED and waiting for your explicit "continue" to begin Phase 1.**
