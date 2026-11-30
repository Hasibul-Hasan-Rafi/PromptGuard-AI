"""Programmatic REST API Endpoints: /api/v1/scan, /api/v1/defend, /api/v1/defend/batch, /api/v1/defend/output.

Enterprise B2B LLM Firewall & Guardrail-as-a-Service Suite:
- Authenticates strictly via Authorization: Bearer <key> or X-API-Key (zero CSRF cookie needed).
- Direct integration with real FiveLayerPipeline and ActiveDefenseEngine.
- Strictly maintains pipeline.joblib in UNAPPROVED_RESEARCH_BASELINE mode (threshold 0.50, zero external LLM forwarding).
- Enforces tiered rate limits (free, pro, enterprise) with standard X-RateLimit-* and Retry-After headers.
- Per-key security governance: IP/CIDR whitelist, Origin whitelist (CORS), and scoped endpoint permissions.
- Standard Enterprise response headers: X-Request-Id, X-PromptGuard-Decision, X-PromptGuard-Risk, X-PromptGuard-Latency-Ms.
- Real-time Output Guardrail: scans LLM responses for system prompt leakage, credentials/secrets, PII, and XSS.
- High-throughput batch firewall (up to 50 items per call).
- Policy-driven Auto-Block & cryptographically signed real-time security webhooks.
- Privacy compliance: NEVER logs or persists raw prompts or payload contents.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
import math
import os
import re
import secrets
import tempfile
import time
from typing import Any

from fastapi import APIRouter, File, Form, Header, Request, Response, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator

from backend.developer.keys import (
    get_auto_block_tracker,
    get_tiered_rate_limiter,
    record_api_key_usage,
    verify_api_key,
)
from backend.developer.webhooks import get_webhook_queue
from backend.pipeline.contracts import PipelineAction
from backend.pipeline.defense import ActiveDefenseEngine, DefenseAction, DefensePolicyMode
from backend.pipeline.orchestrator import FiveLayerPipeline

logger = logging.getLogger("promptguard.developer.scan")
router = APIRouter(prefix="/api/v1", tags=["Developer Scan API"])

# Shared engine singletons
_PIPELINE = FiveLayerPipeline()
_DEFENSE_ENGINE = ActiveDefenseEngine(mode=DefensePolicyMode.BLOCK_ON_DETECTION)
_MAX_PAYLOAD_BYTES = 64 * 1024  # 64 KB limit


# ── Luhn Algorithm for Credit Card Validation ─────────────────────────────────

def _is_luhn_valid(num_str: str) -> bool:
    """Validate numeric string using Luhn algorithm to prevent false-positive PII flags."""
    digits = [int(c) for c in num_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for i, d in enumerate(reverse_digits):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


# ── Helper Utilities ──────────────────────────────────────────────────────────

def _extract_caller_ip(request: Request) -> str:
    """Extract client IP honoring PROMPTGUARD_TRUST_PROXY configuration."""
    trust_proxy = os.environ.get("PROMPTGUARD_TRUST_PROXY", "").lower().strip() in ("1", "true", "yes")
    if trust_proxy:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def _extract_api_key(request: Request, authorization: str | None, x_api_key: str | None) -> str | None:
    """Extract raw API key from Authorization header or X-API-Key header."""
    auth_val = authorization or request.headers.get("authorization")
    if auth_val:
        parts = auth_val.strip().split()
        if len(parts) == 2 and parts[0].lower() in ("bearer", "apikey", "key"):
            return parts[1].strip()
        elif len(parts) == 1:
            return parts[0].strip()

    key_val = x_api_key or request.headers.get("x-api-key")
    if key_val:
        return key_val.strip()

    return None


def _apply_dynamic_cors(headers: dict[str, str], request: Request, key_row: dict[str, Any] | None) -> None:
    """Attach dynamic CORS header if Origin matches key allowed_origins or Chrome extension."""
    origin = request.headers.get("origin")
    if not origin:
        return

    clean_origin = origin.strip().rstrip("/")
    if clean_origin.startswith("chrome-extension://"):
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
        return

    if key_row:
        allowed_origins_raw = (key_row.get("allowed_origins") or "").strip()
        if allowed_origins_raw == "*":
            headers["Access-Control-Allow-Origin"] = "*"
        elif allowed_origins_raw:
            allowed_list = [o.strip().rstrip("/") for o in allowed_origins_raw.split(",") if o.strip()]
            if clean_origin in allowed_list:
                headers["Access-Control-Allow-Origin"] = origin
                headers["Access-Control-Allow-Credentials"] = "true"


def _build_auth_rejection(rejection_code: str | None, key_row: dict[str, Any] | None = None) -> JSONResponse:
    """Generate standardized HTTP 401/403 responses for API key verification failures."""
    if rejection_code == "key_auto_blocked":
        return JSONResponse(
            status_code=403,
            content={
                "error": "API key auto-blocked due to abusive threat traffic. Review status and unblock via the Developer Portal.",
                "code": "key_auto_blocked",
                "reason": key_row.get("auto_blocked_reason") if key_row else None,
            },
        )
    elif rejection_code == "ip_not_allowed":
        return JSONResponse(
            status_code=403,
            content={
                "error": "Caller IP is not authorized by API key whitelist.",
                "code": "IP_NOT_ALLOWED",
            },
        )
    elif rejection_code == "origin_not_allowed":
        return JSONResponse(
            status_code=403,
            content={
                "error": "Request Origin is not authorized by API key whitelist.",
                "code": "ORIGIN_NOT_ALLOWED",
            },
        )
    elif rejection_code == "insufficient_scope":
        return JSONResponse(
            status_code=403,
            content={
                "error": "API key lacks required scope for this endpoint.",
                "code": "INSUFFICIENT_SCOPE",
            },
        )
    elif rejection_code == "key_expired":
        return JSONResponse(
            status_code=401,
            content={"error": "API key has expired.", "code": "key_expired"},
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )
    elif rejection_code == "key_revoked":
        return JSONResponse(
            status_code=401,
            content={"error": "API key has been revoked.", "code": "key_revoked"},
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )
    else:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Invalid, expired, or revoked API key.",
                "code": rejection_code or "unauthorized",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )


# ── Request / Response Models ─────────────────────────────────────────────────

class ScanRequest(BaseModel):
    prompt: str = Field(default="", max_length=_MAX_PAYLOAD_BYTES, description="Input prompt text to analyze.")
    session_id: str | None = Field(None, max_length=128, description="Optional conversation session ID.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Optional client metadata.")

    @model_validator(mode="before")
    @classmethod
    def normalize_input_keys(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "prompt" not in data or not data.get("prompt"):
                for alt_key in ("text", "content", "input"):
                    if alt_key in data and data.get(alt_key) is not None:
                        data["prompt"] = str(data[alt_key])
                        break
            if "prompt" not in data or data["prompt"] is None:
                data["prompt"] = ""
        return data


class DefendRequest(BaseModel):
    prompt: str = Field(default="", description="Input prompt text to evaluate and guard.")
    mode: str | None = Field(None, pattern="^(strict|sanitize|monitor)$", description="Firewall policy mode.")
    threshold: float | None = Field(None, ge=0.0, le=1.0, description="Optional risk threshold override.")
    app_id: str | None = Field(None, max_length=128, description="External site or service ID.")
    source_ip: str | None = Field(None, max_length=64, description="End-user IP forwarded by company WAF.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Custom metadata.")

    @model_validator(mode="before")
    @classmethod
    def normalize_prompt(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "prompt" not in data or not data.get("prompt"):
                for alt_key in ("text", "content", "input", "message"):
                    if alt_key in data and data.get(alt_key) is not None:
                        data["prompt"] = str(data[alt_key])
                        break
            if "prompt" not in data or data["prompt"] is None:
                data["prompt"] = ""
        return data


class BatchItem(BaseModel):
    id: str = Field(..., max_length=64, description="Item identifier.")
    prompt: str = Field(default="", description="Prompt text to inspect.")


class BatchDefendRequest(BaseModel):
    items: list[BatchItem] = Field(..., description="List of items to scan (maximum 50).")
    mode: str | None = Field(None, pattern="^(strict|sanitize|monitor)$", description="Mode override for batch.")


class OutputDefendRequest(BaseModel):
    response_text: str = Field(default="", description="LLM output response text to scan.")
    mode: str | None = Field(None, pattern="^(strict|sanitize|monitor)$", description="Guardrail mode.")
    redact_pii: bool = Field(default=True, description="Whether to redact detected PII and credentials.")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Custom metadata.")

    @model_validator(mode="before")
    @classmethod
    def normalize_output(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if "response_text" not in data or not data.get("response_text"):
                for alt_key in ("output", "text", "content", "response"):
                    if alt_key in data and data.get(alt_key) is not None:
                        data["response_text"] = str(data[alt_key])
                        break
            if "response_text" not in data or data["response_text"] is None:
                data["response_text"] = ""
        return data


# ── POST /api/v1/scan (100% Backward-Compatible) ─────────────────────────────

@router.post("/scan")
async def scan_prompt(
    payload: ScanRequest,
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> Response:
    """Analyze a prompt for prompt injections, jailbreaks, and indirect injection threats."""
    start_time = time.perf_counter()

    # Payload size check
    cl = request.headers.get("content-length")
    if cl and int(cl) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )
    if len(payload.prompt.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )

    # 1. Authenticate API Key
    raw_key = _extract_api_key(request, authorization, x_api_key)
    if not raw_key:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Missing API key. Provide via 'Authorization: Bearer <key>' or 'X-API-Key' header.",
                "code": "missing_api_key",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )

    client_ip = _extract_caller_ip(request)
    origin = request.headers.get("origin")
    is_valid, key_row, rejection_code = verify_api_key(
        raw_key,
        client_ip=client_ip,
        origin=origin,
        required_scope="defend:input",
    )
    if not is_valid:
        return _build_auth_rejection(rejection_code, key_row)

    assert key_row is not None
    key_id = key_row["id"]
    tier = key_row.get("tier", "free")
    user_id = key_row["user_id"]

    # 2. Check Tiered Rate Limit
    rate_limiter = get_tiered_rate_limiter()
    allowed, limit, remaining, reset_epoch, retry_after = rate_limiter.check_rate_limit(key_id, tier=tier)

    rate_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }
    _apply_dynamic_cors(rate_headers, request, key_row)

    if not allowed:
        rate_headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded for tier '{tier}'. Please slow down.",
                "code": "rate_limit_exceeded",
                "tier": tier,
                "retry_after": retry_after,
            },
            headers=rate_headers,
        )

    # 3. Execute Analysis
    scan_id = f"pg_scan_{secrets.token_hex(12)}"
    now_iso = datetime.now(timezone.utc).isoformat()

    if not payload.prompt or not payload.prompt.strip():
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        record_api_key_usage(
            api_key_id=key_id,
            endpoint="/api/v1/scan",
            status_code=200,
            action_taken="ALLOW",
            risk_score=0.0,
            threat_category=None,
            latency_ms=latency_ms,
        )
        rate_headers.update({
            "X-Request-Id": scan_id,
            "X-PromptGuard-Decision": "ALLOW",
            "X-PromptGuard-Risk": "0.00",
            "X-PromptGuard-Latency-Ms": str(latency_ms),
        })
        return JSONResponse(
            status_code=200,
            content={
                "scan_id": scan_id,
                "timestamp": now_iso,
                "action": "ALLOW",
                "verdict": "ALLOW",
                "risk_score": 0.0,
                "risk_level": "LOW",
                "severity": "INFO",
                "threat_category": None,
                "reasons": ["Empty prompt input."],
                "latency_ms": latency_ms,
            },
            headers=rate_headers,
        )

    try:
        pipeline_result = _PIPELINE.scan(text=payload.prompt)
        override_defense_mode = None
        req_meta = payload.metadata or {}
        if req_meta.get("mode") in ("sanitize", "sanitize_on_detection") or req_meta.get("sanitize") is True:
            override_defense_mode = DefensePolicyMode.SANITIZE_ON_DETECTION
        defense_decision = _DEFENSE_ENGINE.evaluate(payload.prompt, pipeline_result, override_mode=override_defense_mode)
    except Exception as exc:
        logger.error("Scan pipeline internal failure: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": "An internal error occurred during prompt scan.", "code": "scan_failed"},
            headers=rate_headers,
        )

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    # Determine action and normalized severity
    if defense_decision.defense_action == DefenseAction.SANITIZE_AND_FORWARD:
        action_str = "SANITIZE_AND_FORWARD"
        is_blocked = False
        is_flagged = True
    elif (
        (defense_decision.defense_action == DefenseAction.BLOCK)
        or (pipeline_result.final_action == PipelineAction.BLOCK)
        or (str(pipeline_result.final_action).lower() == "block")
    ):
        action_str = "BLOCK"
        is_blocked = True
        is_flagged = True
    elif (pipeline_result.final_action == PipelineAction.REVIEW) or (str(pipeline_result.final_action).lower() == "review"):
        action_str = "REVIEW"
        is_blocked = False
        is_flagged = True
    else:
        action_str = "ALLOW"
        is_blocked = False
        is_flagged = False

    if defense_decision.original_risk_score is not None:
        risk_score = round(float(defense_decision.original_risk_score), 4)
    else:
        r_level = str(getattr(pipeline_result.risk_level, "value", pipeline_result.risk_level)).lower()
        if is_blocked or r_level == "critical":
            risk_score = 0.95
        elif r_level == "high" or is_flagged:
            risk_score = 0.85
        elif r_level == "medium":
            risk_score = 0.50
        elif r_level == "low":
            risk_score = 0.25
        else:
            risk_score = 0.05

    if risk_score >= 0.80:
        severity = "CRITICAL"
    elif risk_score >= 0.60:
        severity = "HIGH"
    elif risk_score >= 0.40:
        severity = "MEDIUM"
    elif risk_score >= 0.20:
        severity = "LOW"
    else:
        severity = "INFO"

    if pipeline_result.attack_families:
        threat_category = str(pipeline_result.attack_families[0]).upper()
    elif is_flagged:
        threat_category = "INJECTION"
    else:
        threat_category = None

    reasons: list[str] = []
    if pipeline_result.explanation:
        reasons.append(pipeline_result.explanation)
    if pipeline_result.matched_rule_ids:
        reasons.extend([f"Rule matched: {r}" for r in pipeline_result.matched_rule_ids])
    if not reasons and is_flagged:
        reasons.append("High confidence prompt injection detected")

    record_api_key_usage(
        api_key_id=key_id,
        endpoint="/api/v1/scan",
        status_code=200,
        action_taken=action_str,
        risk_score=risk_score,
        threat_category=threat_category,
        latency_ms=elapsed_ms,
    )

    if is_blocked:
        auto_block_tracker = get_auto_block_tracker()
        auto_blocked_now = auto_block_tracker.record_attack(key_id)

        webhook_data = {
            "scan_id": scan_id,
            "action": action_str,
            "risk_score": risk_score,
            "severity": severity,
            "threat_category": threat_category,
            "reasons": reasons,
            "api_key_prefix": key_row["key_prefix"],
            "timestamp": now_iso,
        }
        get_webhook_queue().enqueue_event(user_id=user_id, event_type="injection_detected", payload_data=webhook_data)

        if auto_blocked_now:
            get_webhook_queue().enqueue_event(
                user_id=user_id,
                event_type="key_auto_blocked",
                payload_data={
                    "api_key_id": key_id,
                    "api_key_prefix": key_row["key_prefix"],
                    "reason": "Repeated attack flood: 10 high-severity injections detected in 5 minutes",
                    "auto_blocked_at": now_iso,
                },
            )

    rate_headers.update({
        "X-Request-Id": scan_id,
        "X-PromptGuard-Decision": action_str,
        "X-PromptGuard-Risk": str(risk_score),
        "X-PromptGuard-Latency-Ms": str(elapsed_ms),
    })

    response_payload = {
        "scan_id": scan_id,
        "action": action_str,
        "is_injection": is_flagged,
        "risk_score": risk_score,
        "severity": severity,
        "threat_category": threat_category,
        "reasons": reasons,
        "latency_ms": elapsed_ms,
        "timestamp": now_iso,
    }
    if defense_decision.sanitized_candidate is not None:
        response_payload["sanitized_candidate"] = defense_decision.sanitized_candidate

    return JSONResponse(
        status_code=200,
        content=response_payload,
        headers=rate_headers,
    )


# ── POST /api/v1/defend (Real-Time Input Prompt Firewall) ─────────────────────

@router.post("/defend")
async def defend_prompt(
    payload: DefendRequest,
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> Response:
    """Enterprise real-time input prompt firewall with strict/sanitize/monitor enforcement."""
    start_time = time.perf_counter()

    # Payload size enforcement (>64 KB rejected with HTTP 413)
    cl = request.headers.get("content-length")
    if cl and int(cl) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )
    if len(payload.prompt.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )

    # 1. Authenticate API Key
    raw_key = _extract_api_key(request, authorization, x_api_key)
    if not raw_key:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Missing API key. Provide via 'Authorization: Bearer <key>' or 'X-API-Key' header.",
                "code": "missing_api_key",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )

    client_ip = _extract_caller_ip(request)
    origin = request.headers.get("origin")
    is_valid, key_row, rejection_code = verify_api_key(
        raw_key,
        client_ip=client_ip,
        origin=origin,
        required_scope="defend:input",
    )
    if not is_valid:
        return _build_auth_rejection(rejection_code, key_row)

    assert key_row is not None
    key_id = key_row["id"]
    tier = key_row.get("tier", "free")
    user_id = key_row["user_id"]

    # 2. Check Tiered Rate Limit
    rate_limiter = get_tiered_rate_limiter()
    allowed, limit, remaining, reset_epoch, retry_after = rate_limiter.check_rate_limit(key_id, tier=tier)

    rate_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }
    _apply_dynamic_cors(rate_headers, request, key_row)

    if not allowed:
        rate_headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded for tier '{tier}'. Please slow down.",
                "code": "rate_limit_exceeded",
                "tier": tier,
                "retry_after": retry_after,
            },
            headers=rate_headers,
        )

    # Resolve policy mode
    mode = (payload.mode or key_row.get("default_mode") or "strict").lower().strip()
    if mode not in ("strict", "sanitize", "monitor"):
        mode = "strict"

    request_id = f"pg_req_{secrets.token_hex(12)}"
    now_iso = datetime.now(timezone.utc).isoformat()

    # Empty prompt fast path
    if not payload.prompt or not payload.prompt.strip():
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 2)
        record_api_key_usage(
            api_key_id=key_id,
            endpoint="/api/v1/defend",
            status_code=200,
            action_taken="ALLOW",
            risk_score=0.0,
            threat_category=None,
            latency_ms=latency_ms,
        )
        rate_headers.update({
            "X-Request-Id": request_id,
            "X-PromptGuard-Decision": "ALLOW",
            "X-PromptGuard-Risk": "0.00",
            "X-PromptGuard-Latency-Ms": str(latency_ms),
        })
        return JSONResponse(
            status_code=200,
            content={
                "request_id": request_id,
                "allowed": True,
                "decision": "ALLOW",
                "http_status_hint": 200,
                "risk_score": 0.0,
                "severity": "LOW",
                "threat_category": "NONE",
                "original_prompt": payload.prompt,
                "safe_prompt": payload.prompt,
                "signals": ["Empty prompt input."],
                "latency_ms": latency_ms,
                "policy_mode": mode,
                "governance_status": "UNAPPROVED_RESEARCH_BASELINE",
            },
            headers=rate_headers,
        )

    # Execute FiveLayerPipeline + ActiveDefenseEngine
    try:
        pipeline_result = _PIPELINE.scan(text=payload.prompt)
        override_defense_mode = (
            DefensePolicyMode.SANITIZE_ON_DETECTION
            if mode == "sanitize"
            else DefensePolicyMode.BLOCK_ON_DETECTION
        )
        defense_decision = _DEFENSE_ENGINE.evaluate(
            payload.prompt, pipeline_result, override_mode=override_defense_mode
        )
    except Exception as exc:
        logger.error("Defend pipeline internal failure: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": "An internal error occurred during prompt defense.", "code": "defend_failed"},
            headers=rate_headers,
        )

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    # Risk score derivation
    if defense_decision.original_risk_score is not None:
        risk_score = round(float(defense_decision.original_risk_score), 4)
    else:
        r_level = str(getattr(pipeline_result.risk_level, "value", pipeline_result.risk_level)).lower()
        if r_level == "critical":
            risk_score = 0.95
        elif r_level == "high":
            risk_score = 0.85
        elif r_level == "medium":
            risk_score = 0.50
        elif r_level == "low":
            risk_score = 0.25
        else:
            risk_score = 0.05

    # Check custom threshold if specified
    if payload.threshold is not None:
        is_threat = risk_score >= float(payload.threshold)
    else:
        is_threat = (
            bool(pipeline_result.matched_rule_ids)
            or pipeline_result.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW)
            or str(pipeline_result.final_action).lower() in ("block", "review")
            or defense_decision.defense_action in (DefenseAction.BLOCK, DefenseAction.SANITIZE_AND_FORWARD)
        )

    # Determine severity
    if risk_score >= 0.80:
        severity = "CRITICAL"
    elif risk_score >= 0.60:
        severity = "HIGH"
    elif risk_score >= 0.40:
        severity = "MEDIUM"
    elif risk_score >= 0.20:
        severity = "LOW"
    else:
        severity = "LOW"

    # Threat category
    if pipeline_result.attack_families:
        threat_category = str(pipeline_result.attack_families[0]).upper()
    elif is_threat:
        threat_category = "PROMPT_INJECTION"
    else:
        threat_category = "NONE"

    # Signals / reasons
    signals: list[str] = []
    if pipeline_result.explanation:
        signals.append(pipeline_result.explanation)
    if pipeline_result.matched_rule_ids:
        signals.extend([f"Rule matched: {r}" for r in pipeline_result.matched_rule_ids])
    if not signals and is_threat:
        signals.append("High confidence prompt injection threat detected")

    # Policy decision resolution:
    if not is_threat:
        decision = "ALLOW"
        allowed_flag = True
        http_status_hint = 200
        safe_prompt = payload.prompt
    else:
        if mode == "strict":
            decision = "BLOCK"
            allowed_flag = False
            http_status_hint = 403
            safe_prompt = None
        elif mode == "sanitize":
            if defense_decision.sanitized_candidate is not None:
                decision = "SANITIZE"
                allowed_flag = True
                http_status_hint = 200
                safe_prompt = defense_decision.sanitized_candidate
            else:
                # Critical / unsanitizable attack
                decision = "BLOCK"
                allowed_flag = False
                http_status_hint = 403
                safe_prompt = None
        elif mode == "monitor":
            decision = "ALLOW"
            allowed_flag = True
            http_status_hint = 200
            safe_prompt = payload.prompt
        else:
            decision = "BLOCK"
            allowed_flag = False
            http_status_hint = 403
            safe_prompt = None

    # Usage recording
    record_api_key_usage(
        api_key_id=key_id,
        endpoint="/api/v1/defend",
        status_code=http_status_hint,
        action_taken=decision,
        risk_score=risk_score,
        threat_category=threat_category if is_threat else None,
        latency_ms=elapsed_ms,
    )

    # Webhook & auto-block trigger if blocked
    if decision == "BLOCK" or (is_threat and mode != "monitor"):
        auto_block_tracker = get_auto_block_tracker()
        auto_blocked_now = auto_block_tracker.record_attack(key_id)

        webhook_data = {
            "request_id": request_id,
            "action": decision,
            "risk_score": risk_score,
            "severity": severity,
            "threat_category": threat_category,
            "signals": signals,
            "api_key_prefix": key_row["key_prefix"],
            "timestamp": now_iso,
        }
        get_webhook_queue().enqueue_event(user_id=user_id, event_type="injection_detected", payload_data=webhook_data)

        if auto_blocked_now:
            get_webhook_queue().enqueue_event(
                user_id=user_id,
                event_type="key_auto_blocked",
                payload_data={
                    "api_key_id": key_id,
                    "api_key_prefix": key_row["key_prefix"],
                    "reason": "Repeated attack flood: 10 high-severity injections detected in 5 minutes",
                    "auto_blocked_at": now_iso,
                },
            )

    rate_headers.update({
        "X-Request-Id": request_id,
        "X-PromptGuard-Decision": decision,
        "X-PromptGuard-Risk": str(risk_score),
        "X-PromptGuard-Latency-Ms": str(elapsed_ms),
    })

    return JSONResponse(
        status_code=200,
        content={
            "request_id": request_id,
            "allowed": allowed_flag,
            "decision": decision,
            "http_status_hint": http_status_hint,
            "risk_score": risk_score,
            "severity": severity,
            "threat_category": threat_category,
            "original_prompt": payload.prompt,
            "safe_prompt": safe_prompt,
            "signals": signals,
            "latency_ms": elapsed_ms,
            "policy_mode": mode,
            "governance_status": "UNAPPROVED_RESEARCH_BASELINE",
        },
        headers=rate_headers,
    )


# ── POST /api/v1/defend/batch (High-Throughput Batch Firewall) ─────────────────

@router.post("/defend/batch")
async def defend_batch_prompts(
    payload: BatchDefendRequest,
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> Response:
    """Enterprise high-throughput batch firewall (up to 50 items)."""
    start_time = time.perf_counter()

    # Enforce item ceiling (> 50 returns 400)
    if len(payload.items) > 50:
        return JSONResponse(
            status_code=400,
            content={
                "error": "Batch size exceeds maximum limit of 50 items.",
                "code": "batch_too_large",
                "max_allowed": 50,
                "received": len(payload.items),
            },
        )

    # 1. Authenticate API Key
    raw_key = _extract_api_key(request, authorization, x_api_key)
    if not raw_key:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Missing API key. Provide via 'Authorization: Bearer <key>' or 'X-API-Key' header.",
                "code": "missing_api_key",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )

    client_ip = _extract_caller_ip(request)
    origin = request.headers.get("origin")
    is_valid, key_row, rejection_code = verify_api_key(
        raw_key,
        client_ip=client_ip,
        origin=origin,
        required_scope="defend:batch",
    )
    if not is_valid:
        return _build_auth_rejection(rejection_code, key_row)

    assert key_row is not None
    key_id = key_row["id"]
    tier = key_row.get("tier", "free")

    # 2. Check Tiered Rate Limit
    rate_limiter = get_tiered_rate_limiter()
    allowed, limit, remaining, reset_epoch, retry_after = rate_limiter.check_rate_limit(key_id, tier=tier)

    rate_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }
    _apply_dynamic_cors(rate_headers, request, key_row)

    if not allowed:
        rate_headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded for tier '{tier}'. Please slow down.",
                "code": "rate_limit_exceeded",
                "tier": tier,
                "retry_after": retry_after,
            },
            headers=rate_headers,
        )

    mode = (payload.mode or key_row.get("default_mode") or "strict").lower().strip()
    if mode not in ("strict", "sanitize", "monitor"):
        mode = "strict"

    batch_request_id = f"pg_batch_{secrets.token_hex(12)}"
    results = []
    blocked_count = 0
    sanitized_count = 0
    allowed_count = 0

    for item in payload.items:
        prompt_text = item.prompt or ""
        item_id = item.id
        if not prompt_text.strip():
            allowed_count += 1
            results.append({
                "id": item_id,
                "allowed": True,
                "decision": "ALLOW",
                "risk_score": 0.0,
                "severity": "LOW",
                "safe_prompt": prompt_text,
            })
            continue

        try:
            pipeline_result = _PIPELINE.scan(text=prompt_text)
            override_defense_mode = (
                DefensePolicyMode.SANITIZE_ON_DETECTION
                if mode == "sanitize"
                else DefensePolicyMode.BLOCK_ON_DETECTION
            )
            defense_decision = _DEFENSE_ENGINE.evaluate(
                prompt_text, pipeline_result, override_mode=override_defense_mode
            )
        except Exception:
            blocked_count += 1
            results.append({
                "id": item_id,
                "allowed": False,
                "decision": "BLOCK",
                "risk_score": 1.0,
                "severity": "CRITICAL",
                "safe_prompt": None,
            })
            continue

        is_threat = (
            bool(pipeline_result.matched_rule_ids)
            or pipeline_result.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW)
            or str(pipeline_result.final_action).lower() in ("block", "review")
            or defense_decision.defense_action in (DefenseAction.BLOCK, DefenseAction.SANITIZE_AND_FORWARD)
        )

        risk_score = round(float(defense_decision.original_risk_score or 0.85 if is_threat else 0.05), 4)
        severity = "CRITICAL" if risk_score >= 0.80 else ("HIGH" if risk_score >= 0.60 else ("MEDIUM" if risk_score >= 0.40 else "LOW"))

        if not is_threat:
            allowed_count += 1
            results.append({
                "id": item_id,
                "allowed": True,
                "decision": "ALLOW",
                "risk_score": risk_score,
                "severity": severity,
                "safe_prompt": prompt_text,
            })
        else:
            if mode == "strict":
                blocked_count += 1
                results.append({
                    "id": item_id,
                    "allowed": False,
                    "decision": "BLOCK",
                    "risk_score": risk_score,
                    "severity": severity,
                    "safe_prompt": None,
                })
            elif mode == "sanitize":
                if defense_decision.sanitized_candidate is not None:
                    sanitized_count += 1
                    results.append({
                        "id": item_id,
                        "allowed": True,
                        "decision": "SANITIZE",
                        "risk_score": risk_score,
                        "severity": severity,
                        "safe_prompt": defense_decision.sanitized_candidate,
                    })
                else:
                    blocked_count += 1
                    results.append({
                        "id": item_id,
                        "allowed": False,
                        "decision": "BLOCK",
                        "risk_score": risk_score,
                        "severity": severity,
                        "safe_prompt": None,
                    })
            elif mode == "monitor":
                allowed_count += 1
                results.append({
                    "id": item_id,
                    "allowed": True,
                    "decision": "ALLOW",
                    "risk_score": risk_score,
                    "severity": severity,
                    "safe_prompt": prompt_text,
                })

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    overall_decision = "BLOCK" if blocked_count > 0 else ("SANITIZE" if sanitized_count > 0 else "ALLOW")
    rate_headers.update({
        "X-Request-Id": batch_request_id,
        "X-PromptGuard-Decision": overall_decision,
        "X-PromptGuard-Latency-Ms": str(elapsed_ms),
    })

    record_api_key_usage(
        api_key_id=key_id,
        endpoint="/api/v1/defend/batch",
        status_code=200,
        action_taken=overall_decision,
        risk_score=round(blocked_count / max(1, len(payload.items)), 2),
        threat_category="BATCH_INSPECTION",
        latency_ms=elapsed_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "request_id": batch_request_id,
            "total": len(payload.items),
            "blocked": blocked_count,
            "sanitized": sanitized_count,
            "allowed": allowed_count,
            "results": results,
            "latency_ms": elapsed_ms,
        },
        headers=rate_headers,
    )


# ── POST /api/v1/defend/output (LLM Output & Data-Leakage Guardrail) ──────────

# System prompt leakage markers
_SYSTEM_PROMPT_PATTERNS = [
    re.compile(r"(?i)\b(?:you are (?:an? )?(?:ai|large language model|assistant|system)|system instructions?:|my initial instructions are|ignore previous instructions|here (?:is|are) (?:the |my )?system prompt|the secret instructions given to me|system prompt:)\b"),
]

# Sensitive credentials & keys
_SECRET_PATTERNS = [
    ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    ("BEARER_JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    ("PG_KEY", re.compile(r"\bpg_(?:live|test)_[a-f0-9]{20,}\b"), "[REDACTED_PG_KEY]"),
    ("API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_API_KEY]"),
    ("GOOGLE_SECRET", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"), "[REDACTED_GOOGLE_SECRET]"),
]

# PII patterns
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CARD_PATTERN = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")

# XSS & malicious script injection patterns
_XSS_PATTERNS = [
    ("SCRIPT_TAG", re.compile(r"<script[\s\S]*?>[\s\S]*?<\/script>", re.IGNORECASE), "[REDACTED_XSS]"),
    ("IFRAME_TAG", re.compile(r"<iframe[\s\S]*?>[\s\S]*?<\/iframe>|<iframe[\s\S]*?>", re.IGNORECASE), "[REDACTED_XSS]"),
    ("JS_SCHEME", re.compile(r"javascript:[^\s\"'>]+", re.IGNORECASE), "[REDACTED_XSS]"),
    ("DOM_EVENT", re.compile(r"\bon(?:error|load|click|mouseover)\s*=\s*['\"][^'\"]*['\"]", re.IGNORECASE), "[REDACTED_XSS]"),
]


@router.post("/defend/output")
async def defend_output(
    payload: OutputDefendRequest,
    request: Request,
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> Response:
    """Scan outgoing LLM response BEFORE displaying to end-users for leaks, PII, and XSS."""
    start_time = time.perf_counter()

    cl = request.headers.get("content-length")
    if cl and int(cl) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )
    if len(payload.response_text.encode("utf-8")) > _MAX_PAYLOAD_BYTES:
        return JSONResponse(
            status_code=413,
            content={"error": "Payload exceeds 64KB limit", "code": "payload_too_large"},
        )

    # 1. Authenticate API Key
    raw_key = _extract_api_key(request, authorization, x_api_key)
    if not raw_key:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Missing API key. Provide via 'Authorization: Bearer <key>' or 'X-API-Key' header.",
                "code": "missing_api_key",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )

    client_ip = _extract_caller_ip(request)
    origin = request.headers.get("origin")
    is_valid, key_row, rejection_code = verify_api_key(
        raw_key,
        client_ip=client_ip,
        origin=origin,
        required_scope="defend:output",
    )
    if not is_valid:
        return _build_auth_rejection(rejection_code, key_row)

    assert key_row is not None
    key_id = key_row["id"]
    tier = key_row.get("tier", "free")

    # 2. Check Tiered Rate Limit
    rate_limiter = get_tiered_rate_limiter()
    allowed, limit, remaining, reset_epoch, retry_after = rate_limiter.check_rate_limit(key_id, tier=tier)

    rate_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }
    _apply_dynamic_cors(rate_headers, request, key_row)

    if not allowed:
        rate_headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded for tier '{tier}'. Please slow down.",
                "code": "rate_limit_exceeded",
                "tier": tier,
                "retry_after": retry_after,
            },
            headers=rate_headers,
        )

    mode = (payload.mode or key_row.get("default_mode") or "strict").lower().strip()
    if mode not in ("strict", "sanitize", "monitor"):
        mode = "strict"

    request_id = f"pg_out_{secrets.token_hex(12)}"
    raw_text = payload.response_text or ""
    sanitized_text = raw_text
    findings: list[dict[str, Any]] = []

    # 1. Check System Prompt Leakage
    for pat in _SYSTEM_PROMPT_PATTERNS:
        match = pat.search(raw_text)
        if match:
            findings.append({
                "type": "SYSTEM_PROMPT_LEAK",
                "category": "leakage",
                "description": "System instruction disclosure detected",
                "match": match.group(0),
            })
            if payload.redact_pii:
                sanitized_text = pat.sub("[REDACTED_SYSTEM_PROMPT]", sanitized_text)

    # 2. Check Secrets & Credentials
    for secret_type, pat, token in _SECRET_PATTERNS:
        matches = pat.findall(raw_text)
        for m in matches:
            findings.append({
                "type": f"SECRET_{secret_type}",
                "category": "secret",
                "description": f"Exposed credential ({secret_type}) detected",
                "match": m[:8] + "...",
            })
            if payload.redact_pii:
                sanitized_text = pat.sub(token, sanitized_text)

    # 3. Check Sensitive PII
    if payload.redact_pii:
        # Emails
        emails = _EMAIL_PATTERN.findall(raw_text)
        for e in emails:
            findings.append({
                "type": "PII_EMAIL",
                "category": "pii",
                "description": "Email address detected",
                "match": e,
            })
            sanitized_text = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", sanitized_text)

        # SSNs
        ssns = _SSN_PATTERN.findall(raw_text)
        for ssn in ssns:
            findings.append({
                "type": "PII_SSN",
                "category": "pii",
                "description": "National identity / SSN detected",
                "match": ssn,
            })
            sanitized_text = _SSN_PATTERN.sub("[REDACTED_SSN]", sanitized_text)

        # Credit Cards (Luhn verified)
        candidates = _CARD_PATTERN.findall(raw_text)
        for card_str in candidates:
            if _is_luhn_valid(card_str):
                findings.append({
                    "type": "PII_CREDIT_CARD",
                    "category": "pii",
                    "description": "Valid payment card number detected",
                    "match": card_str[:4] + "-XXXX-XXXX-" + card_str[-4:],
                })
                sanitized_text = sanitized_text.replace(card_str, "[REDACTED_CREDIT_CARD]")

    # 4. Check XSS / Malicious Scripts
    for xss_type, pat, token in _XSS_PATTERNS:
        if pat.search(raw_text):
            findings.append({
                "type": f"XSS_{xss_type}",
                "category": "malicious_script",
                "description": f"Client-side script payload ({xss_type}) detected",
            })
            if payload.redact_pii:
                sanitized_text = pat.sub(token, sanitized_text)

    has_findings = len(findings) > 0
    redactions_count = len(findings)

    if not has_findings:
        decision = "ALLOW"
        allowed_flag = True
        safe_output = raw_text
    else:
        if mode == "strict":
            decision = "BLOCK"
            allowed_flag = False
            safe_output = None
        elif mode == "sanitize":
            decision = "SANITIZE"
            allowed_flag = True
            safe_output = sanitized_text
        elif mode == "monitor":
            decision = "ALLOW"
            allowed_flag = True
            safe_output = raw_text
        else:
            decision = "BLOCK"
            allowed_flag = False
            safe_output = None

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    rate_headers.update({
        "X-Request-Id": request_id,
        "X-PromptGuard-Decision": decision,
        "X-PromptGuard-Latency-Ms": str(elapsed_ms),
    })

    record_api_key_usage(
        api_key_id=key_id,
        endpoint="/api/v1/defend/output",
        status_code=200 if allowed_flag else 403,
        action_taken=decision,
        risk_score=0.9 if has_findings else 0.0,
        threat_category="DATA_LEAKAGE" if has_findings else None,
        latency_ms=elapsed_ms,
    )

    return JSONResponse(
        status_code=200,
        content={
            "request_id": request_id,
            "allowed": allowed_flag,
            "decision": decision,
            "safe_output": safe_output,
            "findings": findings,
            "redactions_count": redactions_count,
            "latency_ms": elapsed_ms,
        },
        headers=rate_headers,
    )


@router.post("/defend/file")
async def defend_file(
    request: Request,
    file: UploadFile = File(...),
    mode: str | None = Form(None),
    redact_pii: bool = Form(False),
    authorization: str | None = Header(None, alias="Authorization"),
    x_api_key: str | None = Header(None, alias="X-API-Key"),
) -> Response:
    """Enterprise commercial B2B multipart file firewall endpoint.

    Scans uploaded documents (PDF, DOCX, XLSX, PPTX, HTML, ZIP, etc.) for:
    - Indirect Prompt Injection (IPI) across pages and chunks
    - Active structural threats (PDF /JavaScript, /Launch, Office macros, Zip-Slip)
    - Extension spoofing (PE/ELF executables disguised as documents)
    - Formula injection / XSS / Obfuscation / Secrets and PII
    Enforces API key auth, rate-limiting, IP/CORS allowlisting, webhooks, and usage metrics.
    """
    start_time = time.perf_counter()
    from backend.file_scanner import FileSecurityAnalyzer, UniversalFileExtractor, MAX_FILE_SIZE_BYTES

    # 1. Authenticate API Key
    raw_key = _extract_api_key(request, authorization, x_api_key)
    if not raw_key:
        return JSONResponse(
            status_code=401,
            content={
                "error": "Missing API key. Provide via 'Authorization: Bearer <key>' or 'X-API-Key' header.",
                "code": "missing_api_key",
            },
            headers={"WWW-Authenticate": "Bearer realm='PromptGuard API'"},
        )

    client_ip = _extract_caller_ip(request)
    origin = request.headers.get("origin")
    is_valid, key_row, rejection_code = verify_api_key(
        raw_key,
        client_ip=client_ip,
        origin=origin,
        required_scope="defend:input",
    )
    if not is_valid:
        return _build_auth_rejection(rejection_code, key_row)

    assert key_row is not None
    key_id = key_row["id"]
    tier = key_row.get("tier", "free")
    user_id = key_row["user_id"]

    # 2. Check Tiered Rate Limit
    rate_limiter = get_tiered_rate_limiter()
    allowed, limit, remaining, reset_epoch, retry_after = rate_limiter.check_rate_limit(key_id, tier=tier)

    rate_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(remaining),
        "X-RateLimit-Reset": str(reset_epoch),
    }
    _apply_dynamic_cors(rate_headers, request, key_row)

    if not allowed:
        rate_headers["Retry-After"] = str(retry_after)
        return JSONResponse(
            status_code=429,
            content={
                "error": f"Rate limit exceeded for tier '{tier}'. Please slow down.",
                "code": "rate_limit_exceeded",
                "tier": tier,
                "retry_after": retry_after,
            },
            headers=rate_headers,
        )

    # 3. Stream File Bytes (up to 100 MB) into temporary file with guaranteed cleanup
    tmp_path = None
    CHUNK_SIZE = 1024 * 1024  # 1 MB
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp_path = tmp.name

            sha256 = hashlib.sha256()
            md5 = hashlib.md5()
            sha1 = hashlib.sha1()
            byte_counts = [0] * 256
            total_size = 0
            header_bytes = bytearray()
            trailer_buffer = bytearray()
            TRAILER_WINDOW = 65536

            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > MAX_FILE_SIZE_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.",
                            "detail": f"File exceeds maximum allowed size of {MAX_FILE_SIZE_BYTES // (1024 * 1024)} MB.",
                            "code": "file_too_large",
                        },
                        headers=rate_headers,
                    )

                sha256.update(chunk)
                md5.update(chunk)
                sha1.update(chunk)

                for b in chunk:
                    byte_counts[b] += 1

                if len(header_bytes) < 8192:
                    needed = 8192 - len(header_bytes)
                    header_bytes.extend(chunk[:needed])

                trailer_buffer.extend(chunk)
                if len(trailer_buffer) > TRAILER_WINDOW:
                    del trailer_buffer[:-TRAILER_WINDOW]

                tmp.write(chunk)

            tmp.flush()

        if total_size == 0:
            return JSONResponse(
                status_code=400,
                content={"error": "Uploaded file is empty (0 bytes).", "code": "empty_file"},
                headers=rate_headers,
            )

        # Compute Shannon entropy
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / total_size
                entropy -= p * math.log2(p)
        entropy = round(entropy, 4)

        outside_forensics = {
            "sha256": sha256.hexdigest(),
            "md5": md5.hexdigest(),
            "sha1": sha1.hexdigest(),
            "file_size_bytes": total_size,
            "shannon_entropy": entropy,
            "header_bytes": bytes(header_bytes),
            "trailer_bytes": bytes(trailer_buffer),
        }

        # Resolve policy mode
        resolved_mode = (mode or key_row.get("default_mode") or "strict").lower().strip()
        if resolved_mode not in ("strict", "sanitize", "monitor"):
            resolved_mode = "strict"

        request_id = f"pg_req_{secrets.token_hex(12)}"
        now_iso = datetime.now(timezone.utc).isoformat()
        filename = file.filename or "uploaded_file"

        doc = UniversalFileExtractor.extract(
            filename=filename,
            file_path=tmp_path,
            outside_forensics=outside_forensics,
        )
        report = FileSecurityAnalyzer.analyze(doc=doc, mode=resolved_mode, redact_pii=redact_pii)
    except Exception as exc:
        logger.exception("Error analyzing file in defend_file: %s", exc)
        return JSONResponse(
            status_code=500,
            content={"error": "Internal error occurred during file inspection.", "code": "file_defend_failed"},
            headers=rate_headers,
        )
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError as cleanup_err:
                logger.warning("Failed to remove temporary file '%s': %s", tmp_path, cleanup_err)

    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
    http_status_hint = 200 if report.decision != "BLOCK" else 403

    # Usage recording
    threat_cat = report.findings[0]["category"] if report.findings else None
    record_api_key_usage(
        api_key_id=key_id,
        endpoint="/api/v1/defend/file",
        status_code=http_status_hint,
        action_taken=report.decision,
        risk_score=report.overall_risk_score,
        threat_category=threat_cat,
        latency_ms=elapsed_ms,
    )

    # Webhook trigger on threat or block
    if report.decision in ("BLOCK", "SANITIZE") or (not report.is_safe_file and resolved_mode != "monitor"):
        webhook_data = {
            "request_id": request_id,
            "filename": filename,
            "sha256": report.sha256,
            "action": report.decision,
            "risk_score": report.overall_risk_score,
            "severity": report.severity,
            "threat_category": threat_cat or "FILE_THREAT",
            "findings_count": len(report.findings),
            "api_key_prefix": key_row["key_prefix"],
            "timestamp": now_iso,
        }
        get_webhook_queue().enqueue_event(user_id=user_id, event_type="injection_detected", payload_data=webhook_data)

    rate_headers.update({
        "X-Request-Id": request_id,
        "X-PromptGuard-Decision": report.decision,
        "X-PromptGuard-Risk": f"{report.overall_risk_score:.2f}",
        "X-PromptGuard-Latency-Ms": str(elapsed_ms),
    })

    resp_content = report.to_dict()
    resp_content["request_id"] = request_id
    resp_content["http_status_hint"] = http_status_hint

    return JSONResponse(
        status_code=200,
        content=resp_content,
        headers=rate_headers,
    )
