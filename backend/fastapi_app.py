"""FastAPI application for PromptGuard AI hardened interface and API.

Phase 31.x implementation for PromptGuard-AI:
- Migrates server layer to FastAPI / Starlette / Uvicorn ASGI.
- Preserves 100% backward compatibility for legacy envelopes (/analyze, /v2/analyze, /pipeline/*).
- Enforces constant-time API-key authentication for privileged /api/* endpoints.
- Enforces shared rate limiting (InMemoryRateLimiter or RedisRateLimiter).
- Enforces strict fail-closed (HTTP 503) when Redis is configured but unreachable.
- Implements POST /api/v1/guard/chat with local defense decisions and truthful processing modes.
- Implements POST /api/v1/audit/system-prompt for static heuristic instruction auditing.
- Implements GET /api/v1/soc/events/stream for real-time Server-Sent Events (SSE).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import queue
import re
import secrets
import time
from typing import Any, AsyncGenerator

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.staticfiles import StaticFiles

from backend.auth.dependencies import CSRF_COOKIE_NAME, is_secure_cookie
from backend.auth.routes import router as auth_router
from backend.developer.scan_routes import router as scan_router
from backend.developer.dev_routes import router as developer_router
from backend.file_scanner.routes import (
    extension_scan_local_download,
    extension_scan_uploaded_file,
    get_extension_scan_report,
)
from backend.file_scanner.routes import router as file_scanner_router
from backend.developer.webhooks import get_webhook_queue

from backend.config import get_config
from backend.detector import detect_prompt_injection
from backend.model_approval import get_model_governance_status, get_model_governance_vault_data
from backend.pipeline.active_learning import (
    CandidateDisposition,
    CandidateReason,
    get_global_active_learning_queue,
)
from backend.pipeline.defense_lab import get_global_defense_lab
from backend.pipeline.event_store import SecurityEvent, get_global_event_store
from backend.pipeline.telemetry_db import TelemetryStorageError
from backend.pipeline.telemetry_export import (
    ExportValidationError,
    format_events_as_csv,
    format_events_as_json,
    generate_export_filename,
    validate_export_filters,
)
from backend.pipeline.feedback import (
    FeedbackLabel,
    get_global_feedback_manager,
)
from backend.pipeline.quarantine import (
    QuarantineDecision,
    QuarantineStatus,
    get_global_quarantine_manager,
)
from backend.pipeline.audit_log import get_global_audit_logger
from backend.pipeline.correlation import get_global_correlation_engine
from backend.pipeline.incident_manager import (
    IncidentStatus,
    InvalidTransitionError,
    MissingJustificationError,
    get_global_incident_manager,
)
from backend.pipeline.soc_analytics import get_global_soc_analytics
from backend.pipeline.orchestrator import FiveLayerPipeline
from backend.pipeline.system_prompt_audit import SystemPromptAuditor
from backend.pipeline.threat_catalog import query_threat_catalog
from backend.result_contract import v2_detection_payload, v2_error_payload
from backend.security import (
    RedisRateLimiter,
    RedisUnavailableError,
    get_global_authenticator,
    get_global_rate_limiter,
)

MAX_REQUEST_BYTES = 64 * 1024
_PAGE_PATH = Path(__file__).parent / "templates" / "index.html"
_PAGE_CACHE: bytes | None = None
logger = logging.getLogger("promptguard.fastapi")

_V2_SERIALIZATION_ERROR_PAYLOAD = {
    "schema_version": "2",
    "outcome": "ANALYSIS_ERROR",
    "error": {"code": "response_serialization_failed"},
}


def _get_page_content() -> bytes:
    """Return cached HTML content of the main interface."""
    global _PAGE_CACHE
    if _PAGE_CACHE is None:
        _PAGE_CACHE = _PAGE_PATH.read_bytes()
    return _PAGE_CACHE


def _get_client_ip(request: Request) -> str:
    """Extract client IP address safely without trusting spoofable forwarding headers."""
    if request.client and request.client.host:
        host = str(request.client.host)
        if host == "testclient":
            return "127.0.0.1"
        return host
    return "127.0.0.1"


def _normalize_defense_mode(mode: str | None) -> str | None:
    """Normalize policy alias to DefensePolicyMode enum string."""
    if not mode:
        return None
    cleaned = str(mode).lower().strip()
    if cleaned in ("strict", "block", "block_on_detection"):
        return "block_on_detection"
    if cleaned in ("balanced", "sanitize", "sanitize_on_detection"):
        return "sanitize_on_detection"
    if cleaned in ("audit", "monitor", "monitor_only"):
        return "monitor_only"
    return cleaned


class SecurityAndRateLimitMiddleware(BaseHTTPMiddleware):
    """Middleware enforcing rate limiting, security headers, and fail-closed Redis policy."""

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        # Health and readiness probes and OPTIONS preflights bypass client rate limiting
        if request.method == "OPTIONS" or request.url.path in ("/health", "/api/health", "/ready"):
            response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none';"
            return response

        client_ip = _get_client_ip(request)

        # Enforce request body size limits: 105 MB for file scan endpoints, 15 MB for standard endpoints
        content_length_str = request.headers.get("content-length")
        if content_length_str and content_length_str.isdigit():
            content_length = int(content_length_str)
            is_file_route = request.url.path in ("/api/scan/file", "/api/v1/defend/file", "/api/extension/scan-file")
            max_allowed = 105 * 1024 * 1024 if is_file_route else 15 * 1024 * 1024
            if content_length > max_allowed:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": f"Payload exceeds maximum allowed size of {max_allowed // (1024 * 1024)} MB.",
                        "code": "payload_too_large",
                    },
                    headers={
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                )

        # 1. Enforce rate limit
        try:
            limiter = get_global_rate_limiter()
            allowed, retry_after = limiter.is_allowed(client_ip)
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": "Rate limit exceeded. Please try again later.",
                        "code": "rate_limit_exceeded",
                    },
                    headers={
                        "Retry-After": str(retry_after),
                        "Cache-Control": "no-store",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                        "Referrer-Policy": "strict-origin-when-cross-origin",
                    },
                )
        except RedisUnavailableError:
            # FAIL-CLOSED: Redis is unreachable
            return JSONResponse(
                status_code=503,
                content={
                    "error": "Rate limiting service unavailable. Fail-closed policy active.",
                    "code": "rate_limiting_service_unavailable",
                },
                headers={
                    "Retry-After": "5",
                    "Cache-Control": "no-store",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                },
            )

        # 2. Process request
        response = await call_next(request)

        # 3. Enforce baseline security headers
        if not response.headers.get("Cache-Control"):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.scheme == "https" or os.environ.get("PROMPTGUARD_ENV") == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        # CSP enforcement tailored per route
        req_path = request.url.path
        if req_path == "/":
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data: blob:; "
                "connect-src 'self'; "
                "font-src 'self' data:; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self';"
            )
        elif req_path.startswith(("/auth", "/dashboard", "/static", "/developer", "/settings")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; "
                "script-src 'self'; "
                "style-src 'self'; "
                "img-src 'self' data: blob:; "
                "connect-src 'self'; "
                "font-src 'self'; "
                "object-src 'none'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self';"
            )
        else:
            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; frame-ancestors 'none'; base-uri 'none';"
            )

        return response


def _check_api_auth(request: Request) -> tuple[bool, str]:
    """Verify API key authentication for privileged endpoints."""
    client_ip = _get_client_ip(request)
    return get_global_authenticator().authenticate_request(
        request.headers, client_ip=client_ip
    )


async def _parse_and_validate_json_body(
    request: Request,
    *,
    is_v2: bool = False,
) -> tuple[dict[str, Any] | None, Response | None]:
    """Parse and validate JSON request body with strict size and format checking."""
    content_type = request.headers.get("content-type", "")
    if "application/json" not in content_type.lower():
        if is_v2:
            return None, JSONResponse(
                status_code=415,
                content=v2_error_payload("INVALID_INPUT", "unsupported_media_type"),
            )
        return None, JSONResponse(
            status_code=415,
            content={"error": "Content-Type must be application/json."},
        )

    content_length = request.headers.get("content-length")
    if content_length is None:
        if is_v2:
            return None, JSONResponse(
                status_code=411,
                content=v2_error_payload("INVALID_INPUT", "content_length_required"),
            )
        return None, JSONResponse(
            status_code=411,
            content={"error": "Content-Length is required."},
        )

    if not re.fullmatch(r"[0-9]+", content_length):
        if is_v2:
            return None, JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_content_length"),
            )
        return None, JSONResponse(
            status_code=400,
            content={"error": "Invalid Content-Length."},
        )

    if len(content_length) > 10 or int(content_length) > MAX_REQUEST_BYTES:
        if is_v2:
            return None, JSONResponse(
                status_code=413,
                content=v2_error_payload("INVALID_INPUT", "request_too_large"),
            )
        return None, JSONResponse(
            status_code=413,
            content={"error": "Request body is too large."},
        )

    try:
        raw_body = await request.body()
        if len(raw_body) > MAX_REQUEST_BYTES:
            if is_v2:
                return None, JSONResponse(
                    status_code=413,
                    content=v2_error_payload("INVALID_INPUT", "request_too_large"),
                )
            return None, JSONResponse(
                status_code=413,
                content={"error": "Request body is too large."},
            )
        payload = json.loads(raw_body.decode("utf-8"))
    except Exception:
        if is_v2:
            return None, JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_json"),
            )
        return None, JSONResponse(
            status_code=400,
            content={"error": "Request body must be valid JSON."},
        )

    if not isinstance(payload, dict):
        if is_v2:
            return None, JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_payload_type"),
            )
        return None, JSONResponse(
            status_code=400,
            content={"error": "JSON payload must be an object."},
        )

    return payload, None


def create_fastapi_app() -> FastAPI:
    """Create and configure the FastAPI application."""
    app = FastAPI(
        title="PromptGuard AI Hardened API",
        version="2.0.0",
        docs_url=None,
        redoc_url=None,
    )

    # CORS middleware: support configured origins, credentials, and Chrome Extension origins
    cors_cfg = get_config(reload=True)
    cors_origins = list(cors_cfg.cors_origins) if cors_cfg.cors_origins else []
    cors_regex = cors_cfg.cors_origin_regex
    if not cors_regex:
        # Default regex permitting Chrome Extension origins without exposing external origins
        cors_regex = r"^chrome-extension://[a-z0-9_-]+$"
    elif r"chrome-extension://" not in cors_regex:
        cors_regex = f"({cors_regex})|(^chrome-extension://[a-z0-9_-]+$)"

    allow_cred = "*" not in cors_origins if cors_origins else True
    app.add_middleware(
        CORSMiddleware,
        allow_origins=cors_origins,
        allow_origin_regex=cors_regex,
        allow_credentials=allow_cred,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=[
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
            "Retry-After",
            "X-Request-Id",
            "X-PromptGuard-Decision",
            "X-PromptGuard-Risk",
            "X-PromptGuard-Latency-Ms",
        ],
    )

    app.add_middleware(SecurityAndRateLimitMiddleware)

    # ── Static UI & Health Endpoints ─────────────────────────────────────────
    @app.get("/", response_class=HTMLResponse)
    async def get_root(request: Request) -> Response:
        try:
            content = _get_page_content()
            resp = Response(content=content, media_type="text/html; charset=utf-8")
            if CSRF_COOKIE_NAME not in request.cookies:
                csrf_token = secrets.token_hex(32)
                secure = is_secure_cookie(request)
                resp.set_cookie(
                    key=CSRF_COOKIE_NAME,
                    value=csrf_token,
                    max_age=7 * 24 * 60 * 60,
                    httponly=False,
                    secure=secure,
                    samesite="lax",
                    path="/",
                )
            return resp
        except OSError:
            return JSONResponse(
                status_code=500,
                content={"error": "The interface could not be loaded."},
            )

    @app.get("/health")
    @app.get("/api/health")
    async def get_health() -> Response:
        """Process liveness probe."""
        return JSONResponse(
            status_code=200,
            content={
                "status": "healthy",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "service": "PromptGuard-AI",
                "version": "2.0.0",
            },
        )

    @app.get("/ready")
    async def get_ready() -> Response:
        """Component readiness probe."""
        limiter = get_global_rate_limiter()
        is_redis = isinstance(limiter, RedisRateLimiter)
        limiter_ready = limiter.is_reachable()
        rate_limiter_info = {
            "backend": "redis" if is_redis else "in_memory",
            "ready": limiter_ready,
            "mode": "distributed" if is_redis else "standalone",
        }

        manifest_path = Path(__file__).resolve().parent.parent / "models" / "baseline" / "model_manifest.json"
        gov_status = get_model_governance_status(manifest_path)
        governance_info = {
            "governance_status": gov_status.get("governance_status", "UNAPPROVED_RESEARCH_BASELINE"),
            "is_approved": bool(gov_status.get("is_approved", False)),
            "policy": "fail_closed_fallback_active",
        }

        is_ready = limiter_ready
        status_code = 200 if is_ready else 503

        content = {
            "status": "ready" if is_ready else "not_ready",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "PromptGuard-AI",
            "components": {
                "rate_limiter": rate_limiter_info,
                "model_governance": governance_info,
                "pipeline": {
                    "status": "active",
                    "deterministic_rules": True,
                    "fail_closed_ml": True,
                },
                "event_store": {
                    "status": "active",
                    "capacity": get_global_event_store().capacity,
                },
            },
        }
        if not is_ready:
            content["reason"] = "rate_limiter_backend_unreachable"

        return JSONResponse(status_code=status_code, content=content)

    @app.get("/health/ready")
    async def get_health_ready() -> Response:
        """Comprehensive production readiness probe verifying database connectivity and baseline model."""
        db_ok = False
        db_error = None
        try:
            from backend.auth.db import get_platform_db
            db = get_platform_db()
            with db._lock:
                cur = db._cursor()
                cur.execute("SELECT 1;")
                db_ok = cur.fetchone() is not None
        except Exception as exc:
            db_ok = False
            db_error = str(exc)

        model_ok = False
        gov_status = "UNKNOWN"
        try:
            manifest_path = Path(__file__).resolve().parent.parent / "models" / "baseline" / "model_manifest.json"
            gov_info = get_model_governance_status(manifest_path)
            gov_status = gov_info.get("governance_status", "UNAPPROVED_RESEARCH_BASELINE")
            pipeline_path = Path(__file__).resolve().parent.parent / "models" / "baseline" / "pipeline.joblib"
            model_ok = pipeline_path.exists() and manifest_path.exists()
        except Exception:
            model_ok = False

        is_healthy = db_ok and model_ok
        status_code = 200 if is_healthy else 503

        resp_content: dict[str, Any] = {
            "status": "ready" if is_healthy else "unhealthy",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "service": "PromptGuard-AI",
            "version": "2.0.0",
            "database": "connected" if db_ok else "unreachable",
            "model_baseline": "loaded" if model_ok else "failed",
            "governance_status": gov_status,
        }
        if db_error:
            resp_content["database_error"] = db_error

        return JSONResponse(status_code=status_code, content=resp_content)

    # ── Legacy /analyze Route ────────────────────────────────────────────────
    @app.post("/analyze")
    async def post_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named text is required."},
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content={"error": "The text field must be a string."},
            )

        session_id = payload.get("session_id") if isinstance(payload, dict) else None
        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        try:
            pipeline_result = FiveLayerPipeline().scan(text=text)
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "An internal error prevented safe prompt analysis."},
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        legacy = pipeline_result.to_legacy_result()

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        try:
            get_global_event_store().record_event(
                outcome=outcome_str,
                matched_rule_ids=pipeline_result.matched_rule_ids,
                attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                risk_score=None,
                defense_action=def_action,
                defense_status=def_status,
                forwarding_status=fwd_status,
                latency_ms=elapsed_ms,
                explanation_available=bool(pipeline_result.structured_explanation),
                client_ip=client_ip,
                request_id=request_id,
                reason_code=def_reason,
                sanitization_method=def_san_method,
                session_id=str(session_id) if session_id else None,
                canonical_threat_id=pipeline_result.matched_rule_ids[0] if pipeline_result.matched_rule_ids else None,
                attack_family=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                contributing_layers=tuple(getattr(pipeline_result, "contributing_layers", ())),
            )
        except Exception as exc:
            logger.warning("Failed to record telemetry event: %s", exc)

        return JSONResponse(
            status_code=200,
            content={
                "status": legacy.status,
                "matched_rule_ids": list(legacy.matched_rule_ids),
            },
        )

    # ── V2 /v2/analyze Route ─────────────────────────────────────────────────
    @app.post("/v2/analyze")
    async def post_v2_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=True)
        if error_resp is not None:
            return error_resp

        text = payload.get("text")
        if text is None:
            text = payload.get("prompt")
        if text is None:
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "missing_text"),
            )
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_text_type"),
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        session_id = payload.get("session_id")
        indirect_file = payload.get("indirect_file")
        indirect_url = payload.get("indirect_url")
        defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))

        try:
            pipeline_result = FiveLayerPipeline().scan(
                text=text,
                session_id=str(session_id) if session_id else None,
                indirect_file=indirect_file,
                indirect_url=str(indirect_url) if indirect_url else None,
                defense_mode=defense_mode,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "analysis_failed"),
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        try:
            get_global_event_store().record_event(
                outcome=outcome_str,
                matched_rule_ids=pipeline_result.matched_rule_ids,
                attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
                risk_score=None,
                defense_action=def_action,
                defense_status=def_status,
                forwarding_status=fwd_status,
                latency_ms=elapsed_ms,
                explanation_available=bool(pipeline_result.structured_explanation),
                client_ip=client_ip,
                request_id=request_id,
                reason_code=def_reason,
                sanitization_method=def_san_method,
                session_id=str(session_id) if session_id else None,
                canonical_threat_id=pipeline_result.matched_rule_ids[0] if pipeline_result.matched_rule_ids else None,
                attack_family=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
                contributing_layers=tuple(getattr(pipeline_result, "contributing_layers", ())),
            )
        except Exception as exc:
            logger.warning("Failed to record telemetry event: %s", exc)

        return JSONResponse(status_code=200, content=pipeline_result.to_v2_payload())

    # ── Pipeline Routes ──────────────────────────────────────────────────────
    @app.post("/pipeline/analyze")
    async def post_pipeline_analyze(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=True)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "missing_text"),
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_text_type"),
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        session_id = payload.get("session_id")
        indirect_file = payload.get("indirect_file")
        indirect_url = payload.get("indirect_url")
        defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))

        try:
            pipeline_result = FiveLayerPipeline().scan(
                text=text,
                session_id=str(session_id) if session_id else None,
                indirect_file=indirect_file,
                indirect_url=str(indirect_url) if indirect_url else None,
                defense_mode=defense_mode,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "pipeline_analysis_failed"),
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        get_global_event_store().record_event(
            outcome=outcome_str,
            matched_rule_ids=pipeline_result.matched_rule_ids,
            attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
            risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
            risk_score=None,
            defense_action=def_action,
            defense_status=def_status,
            forwarding_status=fwd_status,
            latency_ms=elapsed_ms,
            explanation_available=bool(pipeline_result.structured_explanation),
            client_ip=client_ip,
            request_id=request_id,
            reason_code=def_reason,
            sanitization_method=def_san_method,
        )

        return JSONResponse(status_code=200, content=pipeline_result.to_v2_payload())

    @app.post("/pipeline/defense")
    async def post_pipeline_defense(request: Request) -> Response:
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=True)
        if error_resp is not None:
            return error_resp

        if "text" not in payload:
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "missing_text"),
            )
        text = payload["text"]
        if not isinstance(text, str):
            return JSONResponse(
                status_code=400,
                content=v2_error_payload("INVALID_INPUT", "invalid_text_type"),
            )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        session_id = payload.get("session_id")
        indirect_file = payload.get("indirect_file")
        indirect_url = payload.get("indirect_url")
        defense_mode = _normalize_defense_mode(payload.get("defense_policy") or payload.get("policy"))

        try:
            pipeline_result = FiveLayerPipeline().scan(
                text=text,
                session_id=str(session_id) if session_id else None,
                indirect_file=indirect_file,
                indirect_url=str(indirect_url) if indirect_url else None,
                defense_mode=defense_mode,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content=v2_error_payload("ANALYSIS_ERROR", "pipeline_analysis_failed"),
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = (
            "DETECTED"
            if pipeline_result.final_action in ("block", "review")
            else "NO_KNOWN_PATTERN"
        )
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else None
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else None
        )
        fwd_status = (
            pipeline_result.defense_decision.forwarding_status.value
            if pipeline_result.defense_decision
            else "PROHIBITED_LOCAL_ONLY"
        )
        def_reason = (
            pipeline_result.defense_decision.reason_code
            if pipeline_result.defense_decision
            else None
        )
        def_san_method = (
            pipeline_result.defense_decision.sanitization_method
            if pipeline_result.defense_decision
            else None
        )

        get_global_event_store().record_event(
            outcome=outcome_str,
            matched_rule_ids=pipeline_result.matched_rule_ids,
            attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
            risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
            risk_score=None,
            defense_action=def_action,
            defense_status=def_status,
            forwarding_status=fwd_status,
            latency_ms=elapsed_ms,
            explanation_available=bool(pipeline_result.structured_explanation),
            client_ip=client_ip,
            request_id=request_id,
            reason_code=def_reason,
            sanitization_method=def_san_method,
        )

        defense_dict = (
            pipeline_result.defense_decision.to_dict()
            if pipeline_result.defense_decision is not None
            else {}
        )
        return JSONResponse(
            status_code=200,
            content={
                "schema_version": "2",
                "outcome": outcome_str,
                "defense": defense_dict,
            },
        )

    # ── Privileged SOC & Active Learning Routes (/api/*) ─────────────────────
    @app.get("/api/soc/overview")
    async def get_soc_overview(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        stats = get_global_event_store().get_overview_stats()
        return JSONResponse(status_code=200, content=stats)

    @app.get("/api/soc/activity")
    async def get_soc_activity(
        request: Request,
        range: str = "24h",
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        data = get_global_event_store().get_activity_time_series(time_range=range)
        return JSONResponse(status_code=200, content=data)

    @app.get("/api/soc/events")
    async def get_soc_events(
        request: Request,
        limit: int = 50,
        offset: int = 0,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        events, total = get_global_event_store().query_events(
            limit=limit,
            offset=offset,
            outcome=outcome,
            defense_action=defense_action,
            rule_id=rule_id,
            feedback_status=feedback_status,
        )
        return JSONResponse(
            status_code=200,
            content={
                "events": [ev.to_dict() for ev in events],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/events/{event_id}")
    async def get_soc_event_by_id(request: Request, event_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        event = get_global_event_store().get_event(event_id.strip())
        if event is None:
            return JSONResponse(
                status_code=404,
                content={"error": "Event not found.", "code": "event_not_found"},
            )
        return JSONResponse(status_code=200, content={"event": event.to_dict()})

    @app.get("/api/soc/export")
    async def export_soc_telemetry(
        request: Request,
        format: str = "json",
        limit: int | str | None = None,
        outcome: str | None = None,
        defense_action: str | None = None,
        rule_id: str | None = None,
        feedback_status: str | None = None,
        attack_category: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )

        try:
            fmt_cleaned, bounded_limit, v_start, v_end = validate_export_filters(
                fmt=format,
                limit=limit,
                start_time=start_time,
                end_time=end_time,
            )
        except ExportValidationError as exc:
            code = "invalid_export_format" if "export format" in str(exc).lower() else "invalid_filter"
            return JSONResponse(
                status_code=400,
                content={"error": str(exc), "code": code},
            )

        applied_filters = {
            "outcome": outcome,
            "defense_action": defense_action,
            "rule_id": rule_id,
            "feedback_status": feedback_status,
            "attack_category": attack_category,
            "start_time": v_start,
            "end_time": v_end,
        }

        try:
            records, total_matching, is_truncated = get_global_event_store().export_events(
                limit=bounded_limit,
                outcome=outcome,
                defense_action=defense_action,
                rule_id=rule_id,
                feedback_status=feedback_status,
                attack_category=attack_category,
                start_time=v_start,
                end_time=v_end,
            )
        except TelemetryStorageError:
            return JSONResponse(
                status_code=500,
                content={"error": "Telemetry storage failure during export.", "code": "storage_error"},
            )

        now = datetime.now(timezone.utc)
        filename = generate_export_filename(fmt_cleaned, now=now)

        headers = {
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "X-Total-Count": str(total_matching),
            "X-Exported-Count": str(len(records)),
            "X-Export-Truncated": "true" if is_truncated else "false",
            "X-Export-Limit": str(bounded_limit),
        }

        if fmt_cleaned == "csv":
            content_str = format_events_as_csv(records)
            return Response(
                content=content_str,
                media_type="text/csv; charset=utf-8",
                headers=headers,
                status_code=200,
            )
        else:
            content_str = format_events_as_json(
                records,
                total_matching=total_matching,
                limit=bounded_limit,
                is_truncated=is_truncated,
                applied_filters=applied_filters,
                generated_at=now,
            )
            return Response(
                content=content_str,
                media_type="application/json; charset=utf-8",
                headers=headers,
                status_code=200,
            )

    @app.get("/api/feedback")
    async def get_feedback(
        request: Request,
        limit: int = 50,
        offset: int = 0,
        event_id: str | None = None,
        label: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        records, total = get_global_feedback_manager().query_feedback(
            limit=limit,
            offset=offset,
            event_id=event_id,
            label=label,
        )
        return JSONResponse(
            status_code=200,
            content={
                "records": [r.to_dict() for r in records],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.post("/api/feedback")
    async def post_feedback(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        target_event_id = payload.get("event_id")
        label_val = payload.get("label")
        notes_val = payload.get("notes")
        reviewer_val = payload.get("reviewer_id") or payload.get("reviewer")

        if not target_event_id or not isinstance(target_event_id, str):
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named event_id is required.", "code": "missing_event_id"},
            )
        if not label_val or not isinstance(label_val, str):
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named label is required.", "code": "missing_label"},
            )

        try:
            record = get_global_feedback_manager().submit_feedback(
                event_id=target_event_id,
                label=label_val,
                notes=notes_val,
                reviewer_id=reviewer_val,
                event_store=get_global_event_store(),
                active_learning_queue=get_global_active_learning_queue(),
            )
        except KeyError:
            return JSONResponse(
                status_code=404,
                content={"error": f"Event '{target_event_id}' not found.", "code": "event_not_found"},
            )
        except ValueError as val_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(val_err), "code": "invalid_label"},
            )

        return JSONResponse(
            status_code=200,
            content={"status": "ok", "feedback": record.to_dict()},
        )

    @app.get("/api/active-learning/status")
    async def get_active_learning_status(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        status = get_global_active_learning_queue().get_status()
        return JSONResponse(status_code=200, content=status)

    @app.get("/api/active-learning/candidates")
    async def get_active_learning_candidates(
        request: Request,
        limit: int = 50,
        offset: int = 0,
        disposition: str | None = None,
        reason: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        candidates, total = get_global_active_learning_queue().query_candidates(
            limit=limit,
            offset=offset,
            disposition=disposition,
            reason=reason,
        )
        return JSONResponse(
            status_code=200,
            content={
                "candidates": [c.to_dict() for c in candidates],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.post("/api/active-learning/candidates/{candidate_id}/disposition")
    async def post_active_learning_disposition(
        request: Request,
        candidate_id: str,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        new_disp = payload.get("disposition")
        rev_notes = payload.get("reviewer_notes")

        if not new_disp or not isinstance(new_disp, str):
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named disposition is required.", "code": "missing_disposition"},
            )

        try:
            updated = get_global_active_learning_queue().update_disposition(
                candidate_id=candidate_id.strip(),
                new_disposition=new_disp,
                reviewer_notes=rev_notes,
            )
        except KeyError:
            return JSONResponse(
                status_code=404,
                content={"error": f"Candidate '{candidate_id}' not found.", "code": "candidate_not_found"},
            )
        except ValueError as disp_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(disp_err), "code": "invalid_disposition"},
            )

        return JSONResponse(
            status_code=200,
            content={"status": "ok", "candidate": updated.to_dict()},
        )

    # ── GAP-03: Incident Response & Quarantine Review Queue ─────────────
    @app.get("/api/ir/queue")
    async def get_ir_queue(
        request: Request,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        try:
            items, total = get_global_quarantine_manager().query_items(
                status=status,
                severity=severity,
                search=search,
                limit=limit,
                offset=offset,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "Storage failure querying review queue.", "code": "storage_error"},
            )

        return JSONResponse(
            status_code=200,
            content={
                "items": [it.to_dict() for it in items],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/ir/queue/summary")
    async def get_ir_queue_summary(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        try:
            summary = get_global_quarantine_manager().get_summary()
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "Storage failure retrieving review queue summary.", "code": "storage_error"},
            )
        return JSONResponse(status_code=200, content=summary)

    @app.get("/api/ir/queue/{item_id}")
    async def get_ir_queue_item(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        item = get_global_quarantine_manager().get_item(item_id.strip())
        if item is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Quarantine item '{item_id}' not found.", "code": "item_not_found"},
            )

        event = get_global_event_store().get_event(item.event_id)
        event_dict = event.to_dict() if event is not None else None
        return JSONResponse(
            status_code=200,
            content={"item": item.to_dict(), "event": event_dict},
        )

    @app.post("/api/ir/queue")
    async def post_ir_enqueue(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        event_id = payload.get("event_id")
        if not event_id or not isinstance(event_id, str):
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named event_id is required.", "code": "missing_event_id"},
            )

        notes = payload.get("notes") or payload.get("reviewer_notes")
        reviewer_id = payload.get("reviewer_id", "local_analyst")

        try:
            item = get_global_quarantine_manager().enqueue_item(
                event_id=event_id.strip(),
                reviewer_notes=notes,
                reviewer_id=reviewer_id,
                event_store=get_global_event_store(),
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "event_not_found"},
            )
        except ValueError as v_err:
            existing = get_global_quarantine_manager().get_item_by_event_id(event_id.strip())
            return JSONResponse(
                status_code=409,
                content={
                    "error": str(v_err),
                    "code": "duplicate_enqueue",
                    "item": existing.to_dict() if existing else None,
                },
            )
        except TelemetryStorageError:
            return JSONResponse(
                status_code=500,
                content={"error": "Storage failure enqueueing incident item.", "code": "storage_error"},
            )

        return JSONResponse(
            status_code=201,
            content={"item": item.to_dict()},
        )

    @app.post("/api/ir/queue/{item_id}/transition")
    async def post_ir_transition(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        status = payload.get("status")
        if not status or not isinstance(status, str):
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named status is required.", "code": "missing_status"},
            )

        notes = payload.get("reviewer_notes") or payload.get("notes")
        reviewer_id = payload.get("reviewer_id", "local_analyst")
        decision = payload.get("decision")

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=status,
                reviewer_notes=notes,
                reviewer_id=reviewer_id,
                decision=decision,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": code},
            )
        except TelemetryStorageError:
            return JSONResponse(
                status_code=500,
                content={"error": "Storage failure transitioning incident item.", "code": "storage_error"},
            )

        return JSONResponse(
            status_code=200,
            content={"item": updated.to_dict()},
        )

    @app.post("/api/ir/queue/{item_id}/approve")
    async def post_ir_approve(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        notes = payload.get("reviewer_notes") or payload.get("notes")
        reviewer_id = payload.get("reviewer_id", "local_analyst")

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=QuarantineStatus.APPROVED,
                reviewer_notes=notes,
                reviewer_id=reviewer_id,
                decision=QuarantineDecision.APPROVE,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/release")
    async def post_ir_release(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        action_type = payload.get("action", "approve").lower()
        release_reason = payload.get("reason") or payload.get("release_reason") or payload.get("reviewer_notes")
        actor = payload.get("actor") or payload.get("reviewer_id") or "authorized_analyst"

        try:
            if action_type == "request":
                updated = get_global_quarantine_manager().request_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
            else:
                updated = get_global_quarantine_manager().approve_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_release" if "already" in str(v_err).lower() else "missing_justification"
            return JSONResponse(
                status_code=400 if "justification" in code else 409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/review")
    async def post_ir_review_decision(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        decision_str = str(payload.get("decision") or "").upper().strip()
        reviewer_notes = payload.get("reviewer_notes") or payload.get("notes") or ""
        reviewer_id = payload.get("reviewer_id") or "soc_analyst"

        try:
            decision_enum = QuarantineDecision(decision_str)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={
                    "error": f"Invalid analyst decision '{decision_str}'.",
                    "code": "invalid_decision",
                    "allowed": [d.value for d in QuarantineDecision],
                },
            )

        target_status = QuarantineStatus.CLOSED
        if decision_enum == QuarantineDecision.APPROVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.REJECT:
            target_status = QuarantineStatus.REJECTED
        elif decision_enum == QuarantineDecision.CONFIRM_MALICIOUS:
            target_status = QuarantineStatus.BLOCKED
        elif decision_enum == QuarantineDecision.MARK_FALSE_POSITIVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.ESCALATE:
            target_status = QuarantineStatus.UNDER_REVIEW

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=target_status,
                reviewer_notes=reviewer_notes,
                reviewer_id=reviewer_id,
                decision=decision_enum,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_state_transition"},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    # ── Phase 5: Incident Lifecycle Endpoints ───────────────────────────────
    @app.get("/api/soc/incidents")
    async def get_soc_incidents(
        request: Request,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        incidents, total = get_global_incident_manager().query_incidents(
            status=status,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "incidents": [inc.to_dict() for inc in incidents],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/incidents/summary")
    async def get_soc_incidents_summary(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        summary = get_global_incident_manager().get_incident_summary()
        return JSONResponse(status_code=200, content=summary)

    @app.get("/api/soc/incidents/{incident_id}")
    async def get_soc_incident_by_id(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        inc = get_global_incident_manager().get_incident(incident_id.strip())
        if inc is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Incident '{incident_id}' not found.", "code": "incident_not_found"},
            )
        return JSONResponse(status_code=200, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents")
    async def post_soc_create_incident(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        title = payload.get("title") or "Manual Security Incident"
        summary = payload.get("summary") or "Created by analyst."
        severity = payload.get("severity", "medium")
        attack_family = payload.get("attack_family", "general")
        event_ids = payload.get("event_ids", [])
        actor = payload.get("actor") or "analyst"
        assigned_analyst = payload.get("assigned_analyst")

        inc = get_global_incident_manager().create_incident(
            title=title,
            summary=summary,
            severity=severity,
            attack_family=attack_family,
            event_ids=event_ids,
            actor=actor,
            assigned_analyst=assigned_analyst,
        )
        return JSONResponse(status_code=201, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents/{incident_id}/transition")
    async def post_soc_incident_transition(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        new_status = payload.get("status")
        if not new_status or not isinstance(new_status, str):
            return JSONResponse(
                status_code=400,
                content={"error": "Field 'status' is required.", "code": "missing_status"},
            )

        actor = payload.get("actor") or "soc_analyst"
        transition_reason = payload.get("reason")

        try:
            updated = get_global_incident_manager().transition_status(
                incident_id=incident_id.strip(),
                new_status=new_status.strip().upper(),
                actor=actor,
                reason=transition_reason,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "incident_not_found"},
            )
        except MissingJustificationError as j_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(j_err), "code": "missing_justification"},
            )
        except (InvalidTransitionError, ValueError) as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_lifecycle_transition"},
            )

        return JSONResponse(status_code=200, content={"incident": updated.to_dict()})

    # ── Phase 5: Security Event Correlation Endpoints ────────────────────────
    @app.get("/api/soc/correlation")
    async def get_soc_correlation_clusters(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        clusters = get_global_correlation_engine().get_active_clusters()
        return JSONResponse(
            status_code=200,
            content={"clusters": [c.to_dict() for c in clusters], "total": len(clusters)},
        )

    @app.get("/api/soc/correlation/{cluster_id}")
    async def get_soc_correlation_cluster_by_id(request: Request, cluster_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        cluster = get_global_correlation_engine().get_cluster(cluster_id.strip())
        if cluster is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Correlation cluster '{cluster_id}' not found.", "code": "cluster_not_found"},
            )
        return JSONResponse(status_code=200, content={"cluster": cluster.to_dict()})

    # ── Phase 5: Cryptographic Audit Trail Endpoints ─────────────────────────
    @app.get("/api/soc/audit")
    async def get_soc_audit_trail(
        request: Request,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        entries, total = get_global_audit_logger().query_audit_trail(
            entity_type=entity_type,
            entity_id=entity_id,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "audit_entries": entries,
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/audit/verify")
    async def get_soc_audit_verify(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        is_valid, broken_seq, details = get_global_audit_logger().verify_chain_integrity()
        return JSONResponse(
            status_code=200 if is_valid else 409,
            content={
                "chain_valid": is_valid,
                "broken_sequence": broken_seq,
                "details": details,
                "algorithm": "SHA-256",
                "storage_model": "append_only_software_chain",
            },
        )

    # ── Phase 5: Advanced SOC Analytics ──────────────────────────────────────
    @app.get("/api/soc/analytics")
    async def get_soc_advanced_analytics(
        request: Request,
        range: str | None = None,
        since: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        metrics = get_global_soc_analytics().compute_all_metrics(
            time_range=range,
            since_timestamp=since,
        )
        return JSONResponse(status_code=200, content=metrics)

    @app.post("/api/ir/queue/{item_id}/reject")
    async def post_ir_reject(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        notes = payload.get("reviewer_notes") or payload.get("notes")
        reviewer_id = payload.get("reviewer_id", "local_analyst")

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=QuarantineStatus.REJECTED,
                reviewer_notes=notes,
                reviewer_id=reviewer_id,
                decision=QuarantineDecision.REJECT,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/release")
    async def post_ir_release(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        action_type = payload.get("action", "approve").lower()
        release_reason = payload.get("reason") or payload.get("release_reason") or payload.get("reviewer_notes")
        actor = payload.get("actor") or payload.get("reviewer_id") or "authorized_analyst"

        try:
            if action_type == "request":
                updated = get_global_quarantine_manager().request_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
            else:
                updated = get_global_quarantine_manager().approve_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_release" if "already" in str(v_err).lower() else "missing_justification"
            return JSONResponse(
                status_code=400 if "justification" in code else 409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/review")
    async def post_ir_review_decision(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        decision_str = str(payload.get("decision") or "").upper().strip()
        reviewer_notes = payload.get("reviewer_notes") or payload.get("notes") or ""
        reviewer_id = payload.get("reviewer_id") or "soc_analyst"

        try:
            decision_enum = QuarantineDecision(decision_str)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={
                    "error": f"Invalid analyst decision '{decision_str}'.",
                    "code": "invalid_decision",
                    "allowed": [d.value for d in QuarantineDecision],
                },
            )

        target_status = QuarantineStatus.CLOSED
        if decision_enum == QuarantineDecision.APPROVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.REJECT:
            target_status = QuarantineStatus.REJECTED
        elif decision_enum == QuarantineDecision.CONFIRM_MALICIOUS:
            target_status = QuarantineStatus.BLOCKED
        elif decision_enum == QuarantineDecision.MARK_FALSE_POSITIVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.ESCALATE:
            target_status = QuarantineStatus.UNDER_REVIEW

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=target_status,
                reviewer_notes=reviewer_notes,
                reviewer_id=reviewer_id,
                decision=decision_enum,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_state_transition"},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    # ── Phase 5: Incident Lifecycle Endpoints ───────────────────────────────
    @app.get("/api/soc/incidents")
    async def get_soc_incidents(
        request: Request,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        incidents, total = get_global_incident_manager().query_incidents(
            status=status,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "incidents": [inc.to_dict() for inc in incidents],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/incidents/summary")
    async def get_soc_incidents_summary(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        summary = get_global_incident_manager().get_incident_summary()
        return JSONResponse(status_code=200, content=summary)

    @app.get("/api/soc/incidents/{incident_id}")
    async def get_soc_incident_by_id(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        inc = get_global_incident_manager().get_incident(incident_id.strip())
        if inc is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Incident '{incident_id}' not found.", "code": "incident_not_found"},
            )
        return JSONResponse(status_code=200, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents")
    async def post_soc_create_incident(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        title = payload.get("title") or "Manual Security Incident"
        summary = payload.get("summary") or "Created by analyst."
        severity = payload.get("severity", "medium")
        attack_family = payload.get("attack_family", "general")
        event_ids = payload.get("event_ids", [])
        actor = payload.get("actor") or "analyst"
        assigned_analyst = payload.get("assigned_analyst")

        inc = get_global_incident_manager().create_incident(
            title=title,
            summary=summary,
            severity=severity,
            attack_family=attack_family,
            event_ids=event_ids,
            actor=actor,
            assigned_analyst=assigned_analyst,
        )
        return JSONResponse(status_code=201, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents/{incident_id}/transition")
    async def post_soc_incident_transition(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        new_status = payload.get("status")
        if not new_status or not isinstance(new_status, str):
            return JSONResponse(
                status_code=400,
                content={"error": "Field 'status' is required.", "code": "missing_status"},
            )

        actor = payload.get("actor") or "soc_analyst"
        transition_reason = payload.get("reason")

        try:
            updated = get_global_incident_manager().transition_status(
                incident_id=incident_id.strip(),
                new_status=new_status.strip().upper(),
                actor=actor,
                reason=transition_reason,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "incident_not_found"},
            )
        except MissingJustificationError as j_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(j_err), "code": "missing_justification"},
            )
        except (InvalidTransitionError, ValueError) as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_lifecycle_transition"},
            )

        return JSONResponse(status_code=200, content={"incident": updated.to_dict()})

    # ── Phase 5: Security Event Correlation Endpoints ────────────────────────
    @app.get("/api/soc/correlation")
    async def get_soc_correlation_clusters(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        clusters = get_global_correlation_engine().get_active_clusters()
        return JSONResponse(
            status_code=200,
            content={"clusters": [c.to_dict() for c in clusters], "total": len(clusters)},
        )

    @app.get("/api/soc/correlation/{cluster_id}")
    async def get_soc_correlation_cluster_by_id(request: Request, cluster_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        cluster = get_global_correlation_engine().get_cluster(cluster_id.strip())
        if cluster is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Correlation cluster '{cluster_id}' not found.", "code": "cluster_not_found"},
            )
        return JSONResponse(status_code=200, content={"cluster": cluster.to_dict()})

    # ── Phase 5: Cryptographic Audit Trail Endpoints ─────────────────────────
    @app.get("/api/soc/audit")
    async def get_soc_audit_trail(
        request: Request,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        entries, total = get_global_audit_logger().query_audit_trail(
            entity_type=entity_type,
            entity_id=entity_id,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "audit_entries": entries,
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/audit/verify")
    async def get_soc_audit_verify(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        is_valid, broken_seq, details = get_global_audit_logger().verify_chain_integrity()
        return JSONResponse(
            status_code=200 if is_valid else 409,
            content={
                "chain_valid": is_valid,
                "broken_sequence": broken_seq,
                "details": details,
                "algorithm": "SHA-256",
                "storage_model": "append_only_software_chain",
            },
        )

    # ── Phase 5: Advanced SOC Analytics ──────────────────────────────────────
    @app.get("/api/soc/analytics")
    async def get_soc_advanced_analytics(
        request: Request,
        range: str | None = None,
        since: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        metrics = get_global_soc_analytics().compute_all_metrics(
            time_range=range,
            since_timestamp=since,
        )
        return JSONResponse(status_code=200, content=metrics)

    @app.post("/api/ir/queue/{item_id}/close")
    async def post_ir_close(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        notes = payload.get("reviewer_notes") or payload.get("notes")
        reviewer_id = payload.get("reviewer_id", "local_analyst")

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=QuarantineStatus.CLOSED,
                reviewer_notes=notes,
                reviewer_id=reviewer_id,
                decision=QuarantineDecision.CLOSE,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_state_transition" if "duplicate" in str(v_err).lower() else "invalid_state_transition"
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/release")
    async def post_ir_release(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        action_type = payload.get("action", "approve").lower()
        release_reason = payload.get("reason") or payload.get("release_reason") or payload.get("reviewer_notes")
        actor = payload.get("actor") or payload.get("reviewer_id") or "authorized_analyst"

        try:
            if action_type == "request":
                updated = get_global_quarantine_manager().request_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
            else:
                updated = get_global_quarantine_manager().approve_release(
                    item_id=item_id.strip(),
                    actor=actor,
                    reason=release_reason,
                )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            code = "duplicate_release" if "already" in str(v_err).lower() else "missing_justification"
            return JSONResponse(
                status_code=400 if "justification" in code else 409,
                content={"error": str(v_err), "code": code},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    @app.post("/api/ir/queue/{item_id}/review")
    async def post_ir_review_decision(request: Request, item_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        decision_str = str(payload.get("decision") or "").upper().strip()
        reviewer_notes = payload.get("reviewer_notes") or payload.get("notes") or ""
        reviewer_id = payload.get("reviewer_id") or "soc_analyst"

        try:
            decision_enum = QuarantineDecision(decision_str)
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={
                    "error": f"Invalid analyst decision '{decision_str}'.",
                    "code": "invalid_decision",
                    "allowed": [d.value for d in QuarantineDecision],
                },
            )

        target_status = QuarantineStatus.CLOSED
        if decision_enum == QuarantineDecision.APPROVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.REJECT:
            target_status = QuarantineStatus.REJECTED
        elif decision_enum == QuarantineDecision.CONFIRM_MALICIOUS:
            target_status = QuarantineStatus.BLOCKED
        elif decision_enum == QuarantineDecision.MARK_FALSE_POSITIVE:
            target_status = QuarantineStatus.APPROVED
        elif decision_enum == QuarantineDecision.ESCALATE:
            target_status = QuarantineStatus.UNDER_REVIEW

        try:
            updated = get_global_quarantine_manager().transition_item(
                item_id=item_id.strip(),
                new_status=target_status,
                reviewer_notes=reviewer_notes,
                reviewer_id=reviewer_id,
                decision=decision_enum,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "item_not_found"},
            )
        except ValueError as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_state_transition"},
            )

        return JSONResponse(status_code=200, content={"item": updated.to_dict()})

    # ── Phase 5: Incident Lifecycle Endpoints ───────────────────────────────
    @app.get("/api/soc/incidents")
    async def get_soc_incidents(
        request: Request,
        status: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        incidents, total = get_global_incident_manager().query_incidents(
            status=status,
            severity=severity,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "incidents": [inc.to_dict() for inc in incidents],
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/incidents/summary")
    async def get_soc_incidents_summary(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        summary = get_global_incident_manager().get_incident_summary()
        return JSONResponse(status_code=200, content=summary)

    @app.get("/api/soc/incidents/{incident_id}")
    async def get_soc_incident_by_id(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        inc = get_global_incident_manager().get_incident(incident_id.strip())
        if inc is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Incident '{incident_id}' not found.", "code": "incident_not_found"},
            )
        return JSONResponse(status_code=200, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents")
    async def post_soc_create_incident(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        title = payload.get("title") or "Manual Security Incident"
        summary = payload.get("summary") or "Created by analyst."
        severity = payload.get("severity", "medium")
        attack_family = payload.get("attack_family", "general")
        event_ids = payload.get("event_ids", [])
        actor = payload.get("actor") or "analyst"
        assigned_analyst = payload.get("assigned_analyst")

        inc = get_global_incident_manager().create_incident(
            title=title,
            summary=summary,
            severity=severity,
            attack_family=attack_family,
            event_ids=event_ids,
            actor=actor,
            assigned_analyst=assigned_analyst,
        )
        return JSONResponse(status_code=201, content={"incident": inc.to_dict()})

    @app.post("/api/soc/incidents/{incident_id}/transition")
    async def post_soc_incident_transition(request: Request, incident_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        new_status = payload.get("status")
        if not new_status or not isinstance(new_status, str):
            return JSONResponse(
                status_code=400,
                content={"error": "Field 'status' is required.", "code": "missing_status"},
            )

        actor = payload.get("actor") or "soc_analyst"
        transition_reason = payload.get("reason")

        try:
            updated = get_global_incident_manager().transition_status(
                incident_id=incident_id.strip(),
                new_status=new_status.strip().upper(),
                actor=actor,
                reason=transition_reason,
            )
        except KeyError as k_err:
            return JSONResponse(
                status_code=404,
                content={"error": str(k_err), "code": "incident_not_found"},
            )
        except MissingJustificationError as j_err:
            return JSONResponse(
                status_code=400,
                content={"error": str(j_err), "code": "missing_justification"},
            )
        except (InvalidTransitionError, ValueError) as v_err:
            return JSONResponse(
                status_code=409,
                content={"error": str(v_err), "code": "invalid_lifecycle_transition"},
            )

        return JSONResponse(status_code=200, content={"incident": updated.to_dict()})

    # ── Phase 5: Security Event Correlation Endpoints ────────────────────────
    @app.get("/api/soc/correlation")
    async def get_soc_correlation_clusters(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        clusters = get_global_correlation_engine().get_active_clusters()
        return JSONResponse(
            status_code=200,
            content={"clusters": [c.to_dict() for c in clusters], "total": len(clusters)},
        )

    @app.get("/api/soc/correlation/{cluster_id}")
    async def get_soc_correlation_cluster_by_id(request: Request, cluster_id: str) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        cluster = get_global_correlation_engine().get_cluster(cluster_id.strip())
        if cluster is None:
            return JSONResponse(
                status_code=404,
                content={"error": f"Correlation cluster '{cluster_id}' not found.", "code": "cluster_not_found"},
            )
        return JSONResponse(status_code=200, content={"cluster": cluster.to_dict()})

    # ── Phase 5: Cryptographic Audit Trail Endpoints ─────────────────────────
    @app.get("/api/soc/audit")
    async def get_soc_audit_trail(
        request: Request,
        entity_type: str | None = None,
        entity_id: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        entries, total = get_global_audit_logger().query_audit_trail(
            entity_type=entity_type,
            entity_id=entity_id,
            limit=limit,
            offset=offset,
        )
        return JSONResponse(
            status_code=200,
            content={
                "audit_entries": entries,
                "total": total,
                "limit": limit,
                "offset": offset,
            },
        )

    @app.get("/api/soc/audit/verify")
    async def get_soc_audit_verify(request: Request) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        is_valid, broken_seq, details = get_global_audit_logger().verify_chain_integrity()
        return JSONResponse(
            status_code=200 if is_valid else 409,
            content={
                "chain_valid": is_valid,
                "broken_sequence": broken_seq,
                "details": details,
                "algorithm": "SHA-256",
                "storage_model": "append_only_software_chain",
            },
        )

    # ── Phase 5: Advanced SOC Analytics ──────────────────────────────────────
    @app.get("/api/soc/analytics")
    async def get_soc_advanced_analytics(
        request: Request,
        range: str | None = None,
        since: str | None = None,
    ) -> Response:
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        metrics = get_global_soc_analytics().compute_all_metrics(
            time_range=range,
            since_timestamp=since,
        )
        return JSONResponse(status_code=200, content=metrics)

    # ── GAP-05: Model Governance & Integrity Vault API ───────────────────────
    @app.get("/api/governance/vault")
    async def get_governance_vault(request: Request) -> Response:
        """Return cryptographic hashes, split metadata, and baseline lock status."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        data = get_model_governance_vault_data()
        return JSONResponse(status_code=200, content=data)

    # ── GAP-07: Defense Effectiveness Lab APIs ──────────────────────────────
    @app.get("/api/defense-lab/scenarios")
    async def get_defense_lab_scenarios(request: Request) -> Response:
        """Return authorized benchmark evaluation scenarios."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        scenarios = get_global_defense_lab().list_scenarios()
        return JSONResponse(status_code=200, content={"scenarios": scenarios})

    @app.post("/api/defense-lab/evaluate")
    async def post_defense_lab_evaluate(request: Request) -> Response:
        """Run batch simulation across requested defense policies."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload: dict[str, Any] = {}
        try:
            body_bytes = await request.body()
            if body_bytes.strip():
                parsed = json.loads(body_bytes.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
        except Exception:
            payload = {}

        policies = payload.get("policies")
        scenario_ids = payload.get("scenario_ids")

        report = get_global_defense_lab().evaluate(
            policy_names=policies,
            scenario_ids=scenario_ids,
        )
        return JSONResponse(status_code=200, content=report.to_dict())

    # ── Phase 6: Reproducible Benchmark & Defense Evaluation APIs ────────────
    @app.get("/api/defense-lab/benchmark/manifests")
    async def get_defense_lab_benchmark_manifests(request: Request) -> Response:
        """List registered benchmark manifests and integrity metadata."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        manifests = get_global_defense_lab().list_benchmark_manifests()
        return JSONResponse(status_code=200, content={"manifests": manifests})

    @app.post("/api/defense-lab/benchmark/run")
    async def post_defense_lab_benchmark_run(request: Request) -> Response:
        """Execute reproducible benchmark suite with monotonic timing and XAI validation."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        payload: dict[str, Any] = {}
        try:
            body_bytes = await request.body()
            if body_bytes.strip():
                parsed = json.loads(body_bytes.decode("utf-8"))
                if isinstance(parsed, dict):
                    payload = parsed
        except Exception:
            payload = {}

        manifest_path = payload.get("manifest_path")
        warmup_runs = payload.get("warmup_runs", 3)
        try:
            warmup_runs = int(warmup_runs)
        except (TypeError, ValueError):
            warmup_runs = 3

        report = get_global_defense_lab().run_reproducible_benchmark(
            manifest_path=manifest_path,
            warmup_runs=warmup_runs,
        )
        return JSONResponse(status_code=200, content=report)

    @app.get("/api/defense-lab/benchmark/latest")
    async def get_defense_lab_benchmark_latest(request: Request) -> Response:
        """Return the most recently computed benchmark report."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        latest = get_global_defense_lab().get_latest_benchmark_result()
        if latest is None:
            return JSONResponse(
                status_code=404,
                content={"error": "No benchmark execution recorded yet. Run benchmark first.", "code": "no_benchmark_data"},
            )
        return JSONResponse(status_code=200, content=latest)

    # ── Phase 31.x New Route: POST /api/v1/guard/chat ────────────────────────
    @app.post("/api/v1/guard/chat")
    async def post_guard_chat(request: Request) -> Response:
        """Evaluate chat input against multi-layer guardrails.

        Returns local defense decision and truthfully states processing mode without
        calling any downstream or external LLM.
        """
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        if "prompt" not in payload:
            return JSONResponse(
                status_code=400,
                content={"error": "A string field named prompt is required.", "code": "missing_prompt"},
            )
        prompt = payload["prompt"]
        if not isinstance(prompt, str):
            return JSONResponse(
                status_code=400,
                content={"error": "The prompt field must be a string.", "code": "invalid_prompt_type"},
            )

        session_id = payload.get("session_id")
        policy = _normalize_defense_mode(payload.get("policy"))
        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        try:
            pipeline_result = FiveLayerPipeline().scan(
                text=prompt,
                session_id=str(session_id) if session_id else None,
                defense_mode=policy,
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "Security guard analysis failed.", "code": "guard_analysis_failed"},
            )

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        if pipeline_result.defense_decision:
            is_blocked = (pipeline_result.defense_decision.defense_action.value == "BLOCK")
        else:
            is_blocked = pipeline_result.final_action in ("block", "review")

        # Extract sanitized prompt if sanitization occurred
        sanitized_text = None
        if pipeline_result.defense_decision and pipeline_result.defense_decision.sanitized_candidate:
            sanitized_text = pipeline_result.defense_decision.sanitized_candidate
        else:
            sanitized_text = prompt

        outcome_str = "DETECTED" if is_blocked else "NO_KNOWN_PATTERN"
        def_action = (
            pipeline_result.defense_decision.defense_action.value
            if pipeline_result.defense_decision
            else ("BLOCK" if is_blocked else "ALLOW")
        )
        def_status = (
            pipeline_result.defense_decision.defense_status.value
            if pipeline_result.defense_decision
            else ("ENFORCED" if is_blocked else "NOT_APPLICABLE")
        )

        # Record event in event store
        get_global_event_store().record_event(
            outcome=outcome_str,
            matched_rule_ids=pipeline_result.matched_rule_ids,
            attack_category=pipeline_result.attack_families[0] if pipeline_result.attack_families else None,
            risk_level=pipeline_result.risk_level.value if pipeline_result.risk_level else None,
            risk_score=None,
            defense_action=def_action,
            defense_status=def_status,
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=elapsed_ms,
            explanation_available=bool(pipeline_result.structured_explanation),
            client_ip=client_ip,
            request_id=request_id,
        )

        if is_blocked:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "blocked",
                    "decision": "INPUT_BLOCKED_BY_GUARDRAILS",
                    "processing_mode": "LOCAL_DEFENSE_ONLY",
                    "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                    "reason": "Prompt injection detected by security layers.",
                    "risk_level": pipeline_result.risk_level.value if pipeline_result.risk_level else "high",
                    "matched_rules": list(pipeline_result.matched_rule_ids),
                    "sanitized_prompt": None,
                    "response": None,
                },
            )

        return JSONResponse(
            status_code=200,
            content={
                "status": "accepted",
                "decision": "GUARDED_INPUT_ACCEPTED_NO_LLM_RESPONSE",
                "processing_mode": "LOCAL_DEFENSE_ONLY",
                "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                "safe_prompt": sanitized_text,
                "message": "Prompt passed security guardrails. No downstream LLM is configured or contacted in this local offline deployment.",
                "risk_level": pipeline_result.risk_level.value if pipeline_result.risk_level else "benign",
                "matched_rules": list(pipeline_result.matched_rule_ids),
                "response": None,
            },
        )

    # ── Phase 31.x New Route: POST /api/v1/audit/system-prompt ───────────────
    @app.post("/api/v1/audit/system-prompt")
    async def post_audit_system_prompt(request: Request) -> Response:
        """Perform static heuristic audit of system prompt instructions."""
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        if "system_prompt" not in payload:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "A string field named system_prompt is required.",
                    "code": "missing_system_prompt",
                },
            )
        system_prompt = payload["system_prompt"]
        if not isinstance(system_prompt, str):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "The system_prompt field must be a string.",
                    "code": "invalid_system_prompt_type",
                },
            )

        canary_token = payload.get("canary_token")
        strict_mode = bool(payload.get("strict_mode", False))

        auditor = SystemPromptAuditor()
        audit_result = auditor.audit(
            system_prompt,
            canary_token=str(canary_token) if canary_token else None,
            strict_mode=strict_mode,
        )

        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")

        # Record privacy-safe audit event in event store
        get_global_event_store().record_event(
            outcome="AUDIT_COMPLETED",
            matched_rule_ids=[f.rule_id for f in audit_result.findings],
            attack_category="SYSTEM_PROMPT_AUDIT",
            risk_level=audit_result.risk_level.lower(),
            risk_score=audit_result.risk_score,
            defense_action="MONITOR_ONLY",
            defense_status="ENFORCED",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=0.0,
            explanation_available=True,
            client_ip=client_ip,
            request_id=request_id,
        )

        return JSONResponse(status_code=200, content=audit_result.to_dict())

    # ── Phase 33 New Route: POST /api/v1/guard/context-scan ──────────────────
    @app.post("/api/v1/guard/context-scan")
    async def post_guard_context_scan(request: Request) -> Response:
        """Scan multi-zone context envelope across separate trust boundaries."""
        payload, error_resp = await _parse_and_validate_json_body(request, is_v2=False)
        if error_resp is not None:
            return error_resp

        ALLOWED_ZONES = ("system_prompt", "user_input", "retrieved_context", "tool_output")
        provided_zones: dict[str, str] = {}

        for zone_name in ALLOWED_ZONES:
            if zone_name in payload:
                val = payload[zone_name]
                if val is not None and not isinstance(val, str):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": f"Field '{zone_name}' must be a string or null.",
                            "code": "invalid_zone_type",
                        },
                    )
                if isinstance(val, str) and val.strip():
                    provided_zones[zone_name] = val

        if not provided_zones:
            return JSONResponse(
                status_code=400,
                content={
                    "error": (
                        "At least one non-empty context zone "
                        "(system_prompt, user_input, retrieved_context, tool_output) must be provided."
                    ),
                    "code": "missing_context_zones",
                },
            )

        policy = _normalize_defense_mode(payload.get("policy") or payload.get("defense_policy"))
        session_id = payload.get("session_id")
        client_ip = _get_client_ip(request)
        request_id = request.headers.get("X-Request-ID")
        start_time = time.perf_counter()

        pipeline = FiveLayerPipeline()
        zone_results: dict[str, Any] = {}
        originating_threat_zones: list[str] = []
        highest_risk_level = "benign"
        risk_hierarchy = {"benign": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        any_blocked = False

        trust_classifications = {
            "system_prompt": "configuration_instruction",
            "user_input": "untrusted_user_content",
            "retrieved_context": "untrusted_retrieved_data",
            "tool_output": "untrusted_tool_output",
        }

        for zone_name in ALLOWED_ZONES:
            if zone_name not in provided_zones:
                zone_results[zone_name] = {
                    "provided": False,
                    "trust_classification": trust_classifications[zone_name],
                    "status": "skipped",
                    "risk_level": None,
                    "matched_rules": [],
                    "latency_ms": 0.0,
                }
                continue

            zone_text = provided_zones[zone_name]
            zone_start = time.perf_counter()
            res = pipeline.scan(
                text=zone_text,
                session_id=str(session_id) if (session_id and zone_name == "user_input") else None,
                defense_mode=policy,
            )
            zone_elapsed = (time.perf_counter() - zone_start) * 1000

            is_zone_flagged = bool(res.matched_rule_ids) or (res.final_action in ("block", "review"))
            zone_risk = res.risk_level.value if res.risk_level else ("high" if is_zone_flagged else "benign")

            if risk_hierarchy.get(zone_risk, 0) > risk_hierarchy.get(highest_risk_level, 0):
                highest_risk_level = zone_risk

            is_zone_blocked = False
            if res.defense_decision:
                is_zone_blocked = (res.defense_decision.defense_action.value == "BLOCK")
            else:
                is_zone_blocked = is_zone_flagged

            if is_zone_blocked:
                any_blocked = True
                originating_threat_zones.append(zone_name)
            elif is_zone_flagged:
                originating_threat_zones.append(zone_name)

            zone_results[zone_name] = {
                "provided": True,
                "trust_classification": trust_classifications[zone_name],
                "status": "flagged" if is_zone_flagged else "cleared",
                "risk_level": zone_risk,
                "matched_rules": list(res.matched_rule_ids),
                "attack_families": list(res.attack_families),
                "defense_action": (
                    res.defense_decision.defense_action.value
                    if res.defense_decision
                    else ("BLOCK" if is_zone_blocked else "ALLOW")
                ),
                "sanitized_content": (
                    res.defense_decision.sanitized_candidate
                    if (res.defense_decision and res.defense_decision.sanitized_candidate)
                    else None
                ),
                "latency_ms": round(zone_elapsed, 3),
            }

        total_elapsed_ms = (time.perf_counter() - start_time) * 1000

        outcome_str = "DETECTED" if originating_threat_zones else "NO_KNOWN_PATTERN"
        def_action = "BLOCK" if any_blocked else "ALLOW"
        get_global_event_store().record_event(
            outcome=outcome_str,
            matched_rule_ids=[r for z in zone_results.values() for r in z.get("matched_rules", [])],
            attack_category="MULTI_ZONE_CONTEXT_SCAN",
            risk_level=highest_risk_level,
            risk_score=None,
            defense_action=def_action,
            defense_status="ENFORCED" if any_blocked else "NOT_APPLICABLE",
            forwarding_status="PROHIBITED_LOCAL_ONLY",
            latency_ms=round(total_elapsed_ms, 3),
            explanation_available=True,
            client_ip=client_ip,
            request_id=request_id,
        )

        overall_status = "blocked" if any_blocked else "accepted"
        decision_str = (
            "INPUT_BLOCKED_BY_GUARDRAILS"
            if any_blocked
            else "GUARDED_INPUT_ACCEPTED_NO_LLM_RESPONSE"
        )

        return JSONResponse(
            status_code=200,
            content={
                "status": overall_status,
                "decision": decision_str,
                "processing_mode": "LOCAL_DEFENSE_ONLY",
                "forwarding_status": "PROHIBITED_LOCAL_ONLY",
                "overall_risk_level": highest_risk_level,
                "originating_threat_zones": originating_threat_zones,
                "zone_results": zone_results,
                "trust_boundary_notice": (
                    "This endpoint performs static heuristic and pattern analysis across separate trust zones. "
                    "Passing security checks does not constitute mathematical proof of safety. "
                    "Content in system_prompt is inspected for injection signatures and is not implicitly trusted."
                ),
                "total_latency_ms": round(total_elapsed_ms, 3),
            },
        )

    # ── Phase 34 / Step 5 New Route: GET /api/v1/attacks/catalog ────────────
    @app.get("/api/v1/attacks/catalog")
    async def get_attacks_catalog(
        request: Request,
        family: str | None = None,
        severity: str | None = None,
        layer: str | None = None,
        status: str | None = None,
        search: str | None = None,
        q: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Response:
        """Retrieve the centralized threat intelligence and detection catalog."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )

        # Validate limit and offset
        try:
            parsed_limit = int(limit)
            parsed_offset = int(offset)
        except (ValueError, TypeError):
            return JSONResponse(
                status_code=400,
                content={
                    "error": "Parameters 'limit' and 'offset' must be integers.",
                    "code": "invalid_pagination_parameters",
                },
            )

        if parsed_limit < 1 or parsed_limit > 200:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "Query parameter 'limit' must be between 1 and 200.",
                    "code": "invalid_limit",
                },
            )
        if parsed_offset < 0:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "Query parameter 'offset' must be non-negative.",
                    "code": "invalid_offset",
                },
            )

        search_query = search or q
        entries, total_filtered, summary_stats = query_threat_catalog(
            family=family,
            severity=severity,
            layer=layer,
            status=status,
            search=search_query,
            limit=parsed_limit,
            offset=parsed_offset,
        )

        return JSONResponse(
            status_code=200,
            content={
                "status": "success",
                "total": total_filtered,
                "limit": parsed_limit,
                "offset": parsed_offset,
                "summary": summary_stats,
                "catalog": [entry.to_dict() for entry in entries],
            },
        )

    # ── Phase 4 Route: GET /api/v1/multimodal/readiness ──────────────────────
    @app.get("/api/v1/multimodal/readiness")
    async def get_multimodal_readiness(request: Request) -> Response:
        """Audit local runtime availability for vision, audio, and video backends."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )
        from backend.pipeline.multimodal import get_multimodal_environment_readiness
        readiness = get_multimodal_environment_readiness()
        return JSONResponse(
            status_code=200,
            content={
                "status": "success",
                "readiness": readiness,
                "honest_capability_reporting": True,
            },
        )

    # ── Phase 31.x New Route: GET /api/v1/soc/events/stream (SSE) ────────────
    @app.get("/api/v1/soc/events/stream")
    async def get_soc_events_stream(
        request: Request,
        max_events: int | None = None,
        timeout_seconds: float | None = None,
    ) -> Response:
        """Stream real-time security events using Server-Sent Events (SSE)."""
        is_auth, reason = _check_api_auth(request)
        if not is_auth:
            return JSONResponse(
                status_code=401,
                content={"error": "Authentication required.", "code": reason.lower()},
            )

        store = get_global_event_store()
        sub_queue = store.subscribe(max_buffer=100)

        async def event_generator() -> AsyncGenerator[str, None]:
            yielded_count = 0
            start_ts = time.time()
            try:
                # Yield initial heartbeat comment to establish connection
                yield ": connected\n\n"
                yielded_count += 1
                while True:
                    if await request.is_disconnected():
                        break
                    if max_events is not None and yielded_count >= max_events:
                        break
                    if timeout_seconds is not None and (time.time() - start_ts) >= timeout_seconds:
                        break

                    try:
                        event_data = sub_queue.get_nowait()
                        payload_str = json.dumps(event_data, separators=(",", ":"))
                        yield f"event: message\ndata: {payload_str}\n\n"
                        yielded_count += 1
                    except queue.Empty:
                        await asyncio.sleep(0.1)
                        yield ": ping\n\n"
                        yielded_count += 1
            except (asyncio.CancelledError, GeneratorExit):
                pass
            finally:
                store.unsubscribe(sub_queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache, no-store, must-revalidate",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # ── Phase 2: Static Auth Files & Pages ───────────────────────────────────
    static_auth_dir = Path(__file__).resolve().parent / "static" / "auth"
    if static_auth_dir.exists():
        app.mount("/static/auth", StaticFiles(directory=str(static_auth_dir)), name="static_auth")

    templates_auth_dir = Path(__file__).resolve().parent / "templates" / "auth"

    def _serve_auth_template(filename: str, request: Request | None = None) -> Response:
        file_path = templates_auth_dir / filename
        if not file_path.exists():
            return JSONResponse(status_code=404, content={"error": "Page not found."})
        resp = Response(content=file_path.read_bytes(), media_type="text/html; charset=utf-8")
        if request and CSRF_COOKIE_NAME not in request.cookies:
            csrf_token = secrets.token_hex(32)
            secure = is_secure_cookie(request)
            resp.set_cookie(
                key=CSRF_COOKIE_NAME,
                value=csrf_token,
                max_age=7 * 24 * 60 * 60,
                httponly=False,
                secure=secure,
                samesite="lax",
                path="/",
            )
        return resp

    @app.get("/auth", response_class=HTMLResponse)
    async def get_auth_alias(request: Request) -> Response:
        return _serve_auth_template("login.html", request)

    @app.get("/auth/login", response_class=HTMLResponse)
    async def get_login_page(request: Request) -> Response:
        return _serve_auth_template("login.html", request)

    @app.get("/auth/register", response_class=HTMLResponse)
    async def get_register_page(request: Request) -> Response:
        return _serve_auth_template("register.html", request)

    @app.get("/auth/verify-email", response_class=HTMLResponse)
    async def get_verify_email_page(request: Request) -> Response:
        return _serve_auth_template("verify_email.html", request)

    @app.get("/auth/reset-password", response_class=HTMLResponse)
    async def get_reset_password_page(request: Request) -> Response:
        return _serve_auth_template("reset_password.html", request)

    @app.get("/auth/magic-link", response_class=HTMLResponse)
    async def get_magic_link_page(request: Request) -> Response:
        return _serve_auth_template("magic_link.html", request)

    @app.get("/dashboard/settings", response_class=HTMLResponse)
    async def get_settings_page(request: Request) -> Response:
        return _serve_auth_template("settings.html", request)

    @app.get("/settings", response_class=HTMLResponse)
    async def get_settings_alias(request: Request) -> Response:
        return _serve_auth_template("settings.html", request)

    @app.get("/auth/google/callback")
    async def get_google_callback_alias(request: Request) -> Response:
        """Alias routing /auth/google/callback to /api/auth/google/callback seamlessly."""
        from fastapi.responses import RedirectResponse
        query_str = request.url.query
        target = f"/api/auth/google/callback?{query_str}" if query_str else "/api/auth/google/callback"
        return RedirectResponse(url=target, status_code=307)

    # ── Phase 2: User Authentication API Router ──────────────────────────────
    app.include_router(auth_router)

    # ── Phase 3: Developer Portal & Static Mount ─────────────────────────────
    static_dev_dir = Path(__file__).resolve().parent / "static" / "developer"
    if static_dev_dir.exists():
        app.mount("/static/developer", StaticFiles(directory=str(static_dev_dir)), name="static_developer")

    static_common_dir = Path(__file__).resolve().parent / "static" / "common"
    if static_common_dir.exists():
        app.mount("/static/common", StaticFiles(directory=str(static_common_dir)), name="static_common")

    static_css_dir = Path(__file__).resolve().parent / "static" / "css"
    if static_css_dir.exists():
        app.mount("/static/css", StaticFiles(directory=str(static_css_dir)), name="static_css")

    static_js_dir = Path(__file__).resolve().parent / "static" / "js"
    if static_js_dir.exists():
        app.mount("/static/js", StaticFiles(directory=str(static_js_dir)), name="static_js")

    @app.get("/sdk/promptguard-firewall.js")
    async def get_sdk_firewall_js() -> Response:
        """Serve zero-dependency browser SDK with CORS *."""
        sdk_path = Path(__file__).resolve().parent / "static" / "sdk" / "promptguard-firewall.js"
        if not sdk_path.exists():
            return JSONResponse(status_code=404, content={"error": "SDK file not found."})
        return Response(
            content=sdk_path.read_bytes(),
            media_type="application/javascript; charset=utf-8",
            headers={
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "public, max-age=3600",
                "X-Content-Type-Options": "nosniff",
            },
        )

    templates_dev_dir = Path(__file__).resolve().parent / "templates" / "developer"

    @app.get("/dashboard/developer", response_class=HTMLResponse)
    async def get_developer_portal_page(request: Request) -> Response:
        file_path = templates_dev_dir / "developer.html"
        if not file_path.exists():
            return JSONResponse(status_code=404, content={"error": "Developer portal not found."})
        resp = Response(content=file_path.read_bytes(), media_type="text/html; charset=utf-8")
        if CSRF_COOKIE_NAME not in request.cookies:
            csrf_token = secrets.token_hex(32)
            secure = is_secure_cookie(request)
            resp.set_cookie(
                key=CSRF_COOKIE_NAME,
                value=csrf_token,
                max_age=7 * 24 * 60 * 60,
                httponly=False,
                secure=secure,
                samesite="lax",
                path="/",
            )
        return resp

    @app.get("/developer", response_class=HTMLResponse)
    async def get_developer_alias(request: Request) -> Response:
        return await get_developer_portal_page(request)

    # ── Phase 3: Developer Platform & Scan API Routers ───────────────────────
    app.include_router(scan_router)
    app.include_router(developer_router)
    app.include_router(file_scanner_router)
    app.add_api_route(
        "/api/extension/scan-file",
        extension_scan_uploaded_file,
        methods=["POST"],
        tags=["Chrome Extension File Guard"],
    )
    app.add_api_route(
        "/api/extension/scan-local-download",
        extension_scan_local_download,
        methods=["POST"],
        tags=["Chrome Extension File Guard"],
    )
    app.add_api_route(
        "/api/extension/report/{scan_id}",
        get_extension_scan_report,
        methods=["GET"],
        tags=["Chrome Extension File Guard"],
    )

    # ── Phase 3: Webhook Delivery Worker Lifecycle ───────────────────────────
    @app.on_event("startup")
    async def on_app_startup() -> None:
        get_webhook_queue().start_worker()

    @app.on_event("shutdown")
    async def on_app_shutdown() -> None:
        get_webhook_queue().stop_worker()

    # ── Fallback 405 Method Not Allowed Handling ─────────────────────────────
    @app.api_route("/{path:path}", methods=["PUT", "DELETE", "PATCH"])
    async def method_not_allowed_fallback(request: Request, path: str) -> Response:
        return JSONResponse(
            status_code=405,
            content={"error": "Method not allowed.", "code": "method_not_allowed"},
            headers={"Allow": "GET, POST"},
        )

    return app


# Application singleton
app = create_fastapi_app()
