"""Developer Portal Management API Router: /api/developer/*.

Phase 3 implementation:
- Requires Phase 2 authenticated user session + double-submit pg_csrf cookie token verification.
- CRUD for API keys (pg_live_... / pg_test_...); raw key returned ONCE at creation.
- Manual unblock control for auto-blocked keys.
- Real aggregate and time-series usage analytics.
- Webhook registration with dual-phase SSRF validation, test pings, and delivery logs.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
import secrets
from typing import Any
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from backend.auth.db import get_platform_db
from backend.auth.dependencies import require_authenticated_user, verify_csrf_token
from backend.developer.keys import (
    generate_api_key,
    get_auto_block_tracker,
)
from backend.developer.webhooks import (
    generate_webhook_secret,
    get_webhook_queue,
    SSRFValidationError,
    validate_webhook_url,
)

logger = logging.getLogger("promptguard.developer.routes")
router = APIRouter(prefix="/api/developer", tags=["Developer Management API"])


# ── Request Models ───────────────────────────────────────────────────────────

class CreateKeyRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64, description="Friendly name for this key.")
    key_type: str = Field("live", pattern="^(live|test)$", description="'live' or 'test'")
    tier: str = Field("free", pattern="^(free|pro|enterprise)$", description="Service tier")
    expires_in_days: int | None = Field(None, ge=1, le=365, description="Optional lifespan in days.")
    allowed_origins: str | None = Field(default="", max_length=512, description="Comma-separated web origins")
    allowed_ips: str | None = Field(default="", max_length=512, description="Comma-separated IPs / CIDRs")
    scopes: list[str] | str | None = Field(default_factory=lambda: ["defend:input", "defend:output", "defend:batch"])
    default_mode: str | None = Field(default="strict", pattern="^(strict|sanitize|monitor)$")


class CreateWebhookRequest(BaseModel):
    url: str = Field(..., max_length=512, description="Target HTTP(S) URL for webhooks.")
    description: str | None = Field(None, max_length=256)
    events: list[str] = Field(default_factory=lambda: ["injection_detected", "key_auto_blocked"])


# ── API Key Management ───────────────────────────────────────────────────────

@router.get("/keys")
async def list_api_keys(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List all API keys belonging to the authenticated user."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, name, key_prefix, key_type, tier, scopes, request_count,
                   last_used_at, expires_at, is_active, is_auto_blocked, auto_blocked_at,
                   auto_blocked_reason, created_at, revoked_at,
                   allowed_origins, allowed_ips, default_mode
            FROM api_keys
            WHERE user_id = ?
            ORDER BY created_at DESC;
            """,
            (current_user["id"],),
        )
        rows = [dict(r) for r in cur.fetchall()]

    for r in rows:
        raw_s = r.get("scopes")
        if isinstance(raw_s, str) and raw_s.startswith("["):
            try:
                r["scopes"] = json.loads(raw_s)
            except Exception:
                r["scopes"] = ["defend:input", "defend:output", "defend:batch"]
        elif isinstance(raw_s, str):
            r["scopes"] = [s.strip() for s in raw_s.split(",") if s.strip()]
        elif not raw_s:
            r["scopes"] = ["defend:input", "defend:output", "defend:batch"]

    return {"keys": rows}


@router.post("/keys")
async def create_api_key(
    payload: CreateKeyRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Create a new API key. Raw key is returned ONLY once in this response."""
    verify_csrf_token(request)

    key_id = str(uuid.uuid4())
    raw_key, prefix, key_hash = generate_api_key(key_type=payload.key_type)
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()

    expires_at = None
    if payload.expires_in_days:
        expires_at = (now_dt + timedelta(days=payload.expires_in_days)).isoformat()

    # Normalize scopes
    if isinstance(payload.scopes, list):
        scopes_str = json.dumps(payload.scopes)
    elif isinstance(payload.scopes, str):
        scopes_str = json.dumps([s.strip() for s in payload.scopes.split(",") if s.strip()])
    else:
        scopes_str = json.dumps(["defend:input", "defend:output", "defend:batch"])

    allowed_origins = (payload.allowed_origins or "").strip()
    allowed_ips = (payload.allowed_ips or "").strip()
    default_mode = (payload.default_mode or "strict").strip()

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            INSERT INTO api_keys (
                id, user_id, name, key_prefix, key_hash, key_type, tier,
                scopes, request_count, expires_at, is_active, created_at,
                allowed_origins, allowed_ips, default_mode
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 1, ?, ?, ?, ?);
            """,
            (
                key_id,
                current_user["id"],
                payload.name.strip(),
                prefix,
                key_hash,
                payload.key_type,
                payload.tier,
                scopes_str,
                expires_at,
                now_iso,
                allowed_origins,
                allowed_ips,
                default_mode,
            ),
        )
        db._conn.commit()

    return {
        "status": "success",
        "raw_key": raw_key,  # Returned ONCE!
        "key": {
            "id": key_id,
            "name": payload.name.strip(),
            "key_prefix": prefix,
            "key_type": payload.key_type,
            "tier": payload.tier,
            "expires_at": expires_at,
            "created_at": now_iso,
            "allowed_origins": allowed_origins,
            "allowed_ips": allowed_ips,
            "default_mode": default_mode,
            "scopes": json.loads(scopes_str),
        },
    }


@router.post("/keys/{key_id}/revoke")
async def revoke_api_key(
    key_id: str,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Instantly revoke an API key."""
    verify_csrf_token(request)
    now_iso = datetime.now(timezone.utc).isoformat()
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            UPDATE api_keys
            SET is_active = 0, revoked_at = ?
            WHERE id = ? AND user_id = ?;
            """,
            (now_iso, key_id, current_user["id"]),
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail={"error": "API key not found.", "code": "key_not_found"})
        db._conn.commit()

    return {"status": "success", "message": "API key revoked successfully."}


@router.post("/keys/{key_id}/unblock")
async def unblock_api_key(
    key_id: str,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Manually unblock an auto-blocked API key."""
    verify_csrf_token(request)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id FROM api_keys WHERE id = ? AND user_id = ?;", (key_id, current_user["id"]))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail={"error": "API key not found.", "code": "key_not_found"})

    success = get_auto_block_tracker().manual_unblock(
        api_key_id=key_id,
        actor_id=current_user["id"],
        reason="Manual user unblock via Developer Portal",
    )
    if not success:
        raise HTTPException(status_code=400, detail={"error": "Failed to unblock key.", "code": "unblock_failed"})

    return {"status": "success", "message": "API key successfully unblocked."}


# ── Usage & Analytics ────────────────────────────────────────────────────────

@router.get("/usage")
async def get_developer_usage_metrics(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Retrieve real aggregate usage and threat metrics across user keys."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        # Total requests, blocked, avg latency
        cur.execute(
            """
            SELECT
                COUNT(u.id) AS total_scans,
                SUM(CASE WHEN u.action_taken = 'BLOCK' THEN 1 ELSE 0 END) AS total_blocked,
                AVG(u.latency_ms) AS avg_latency_ms
            FROM api_key_usage u
            JOIN api_keys k ON u.api_key_id = k.id
            WHERE k.user_id = ?;
            """,
            (current_user["id"],),
        )
        agg = cur.fetchone()

        # Breakdown by key
        cur.execute(
            """
            SELECT id, name, key_prefix, key_type, tier, request_count, is_auto_blocked
            FROM api_keys
            WHERE user_id = ?;
            """,
            (current_user["id"],),
        )
        keys_summary = [dict(r) for r in cur.fetchall()]

    total_scans = agg["total_scans"] if agg and agg["total_scans"] else 0
    total_blocked = agg["total_blocked"] if agg and agg["total_blocked"] else 0
    avg_latency = round(agg["avg_latency_ms"], 2) if agg and agg["avg_latency_ms"] else 0.0

    return {
        "overview": {
            "total_scans": total_scans,
            "total_blocked": total_blocked,
            "avg_latency_ms": avg_latency,
            "block_rate_percent": round((total_blocked / total_scans * 100), 2) if total_scans > 0 else 0.0,
        },
        "keys": keys_summary,
    }


# ── Webhooks Management ──────────────────────────────────────────────────────

@router.get("/webhooks")
async def list_webhooks(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List registered webhooks for authenticated user."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, url, description, events, is_active, created_at, updated_at
            FROM webhooks
            WHERE user_id = ?
            ORDER BY created_at DESC;
            """,
            (current_user["id"],),
        )
        rows = [dict(r) for r in cur.fetchall()]

    for r in rows:
        try:
            r["events"] = json.loads(r["events"])
        except Exception:
            r["events"] = ["injection_detected"]

    return {"webhooks": rows}


@router.post("/webhooks")
async def register_webhook(
    payload: CreateWebhookRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Register a new webhook destination with SSRF validation."""
    verify_csrf_token(request)

    # 1. Enforce strict SSRF check on target URL
    try:
        validated_url = validate_webhook_url(payload.url)
    except SSRFValidationError as err:
        raise HTTPException(
            status_code=400,
            detail={"error": f"Invalid webhook URL: {err}", "code": "ssrf_validation_failed"},
        )

    webhook_id = str(uuid.uuid4())
    signing_secret = generate_webhook_secret()
    now_iso = datetime.now(timezone.utc).isoformat()
    events_json = json.dumps(payload.events)

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            INSERT INTO webhooks (
                id, user_id, url, description, events, signing_secret, is_active, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?);
            """,
            (
                webhook_id,
                current_user["id"],
                validated_url,
                payload.description.strip() if payload.description else None,
                events_json,
                signing_secret,
                now_iso,
                now_iso,
            ),
        )
        db._conn.commit()

    return {
        "status": "success",
        "webhook": {
            "id": webhook_id,
            "url": validated_url,
            "description": payload.description,
            "events": payload.events,
            "is_active": True,
            "created_at": now_iso,
        },
        "signing_secret": signing_secret,  # Displayed ONCE to user
    }


@router.post("/webhooks/{webhook_id}/test")
async def test_webhook(
    webhook_id: str,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Send an immediate test ping delivery to the webhook."""
    verify_csrf_token(request)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id FROM webhooks WHERE id = ? AND user_id = ?;", (webhook_id, current_user["id"]))
        if not cur.fetchone():
            raise HTTPException(status_code=404, detail={"error": "Webhook not found.", "code": "webhook_not_found"})

    delivery_ids = get_webhook_queue().enqueue_event(
        user_id=current_user["id"],
        event_type="test_ping",
        payload_data={"message": "PromptGuard webhook test delivery", "ping": True},
    )

    return {"status": "success", "message": "Test webhook dispatched to queue.", "delivery_ids": delivery_ids}


@router.delete("/webhooks/{webhook_id}")
async def delete_webhook(
    webhook_id: str,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Delete a registered webhook."""
    verify_csrf_token(request)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute("DELETE FROM webhooks WHERE id = ? AND user_id = ?;", (webhook_id, current_user["id"]))
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail={"error": "Webhook not found.", "code": "webhook_not_found"})
        db._conn.commit()

    return {"status": "success", "message": "Webhook deleted."}


@router.get("/webhooks/{webhook_id}/deliveries")
async def list_webhook_deliveries(
    webhook_id: str,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List recent delivery logs for a specific webhook."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, event_type, attempt_count, max_attempts, status,
                   last_attempt_at, next_retry_at, response_status_code, error_message, created_at
            FROM webhook_deliveries
            WHERE webhook_id = ? AND user_id = ?
            ORDER BY created_at DESC
            LIMIT 20;
            """,
            (webhook_id, current_user["id"]),
        )
        rows = [dict(r) for r in cur.fetchall()]

    return {"deliveries": rows}


# ── Blocked Attempts Query & Telemetry ────────────────────────────────────────

@router.get("/blocks")
async def list_blocked_attempts(
    limit: int = 20,
    offset: int = 0,
    severity: str | None = None,
    api_key_id: str | None = None,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List paginated blocked threat attempts with optional severity filter."""
    safe_limit = max(1, min(100, limit))
    safe_offset = max(0, offset)

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        query = """
            SELECT u.id, u.api_key_id, k.key_prefix, u.timestamp, u.status_code,
                   u.action_taken, u.risk_score, u.threat_category, u.latency_ms
            FROM api_key_usage u
            JOIN api_keys k ON u.api_key_id = k.id
            WHERE k.user_id = ? AND u.action_taken = 'BLOCK'
        """
        params: list[Any] = [current_user["id"]]

        if api_key_id:
            query += " AND u.api_key_id = ?"
            params.append(api_key_id)

        if severity:
            sev_upper = severity.upper()
            if sev_upper == "CRITICAL":
                query += " AND u.risk_score >= 0.80"
            elif sev_upper == "HIGH":
                query += " AND u.risk_score >= 0.60 AND u.risk_score < 0.80"
            elif sev_upper == "MEDIUM":
                query += " AND u.risk_score >= 0.40 AND u.risk_score < 0.60"
            elif sev_upper == "LOW":
                query += " AND u.risk_score < 0.40"

        # Count total
        count_query = f"SELECT COUNT(*) as total FROM ({query})"
        cur.execute(count_query, params)
        count_row = cur.fetchone()
        total = count_row["total"] if count_row else 0

        # Fetch page
        query += " ORDER BY u.timestamp DESC LIMIT ? OFFSET ?;"
        page_params = list(params) + [safe_limit, safe_offset]
        cur.execute(query, page_params)
        rows = [dict(r) for r in cur.fetchall()]

    # Add normalized severity label
    for r in rows:
        sc = r.get("risk_score") or 0.0
        if sc >= 0.80:
            r["severity"] = "CRITICAL"
        elif sc >= 0.60:
            r["severity"] = "HIGH"
        elif sc >= 0.40:
            r["severity"] = "MEDIUM"
        else:
            r["severity"] = "LOW"

    return {
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "items": rows,
    }


# ── Chrome Extension ZIP Package Download ────────────────────────────────────

@router.get("/extension-zip")
async def download_extension_zip(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> FileResponse:
    """Download the pre-packaged Chrome Extension Manifest V3 ZIP archive."""
    # Strictly hardcoded absolute path to the extension zip — zero user input/path traversal
    zip_path = (Path(__file__).resolve().parent.parent.parent / "extension" / "promptguard-extension.zip").resolve()

    if not zip_path.is_file():
        raise HTTPException(
            status_code=404,
            detail={
                "error": "Extension ZIP archive has not been built yet. Run build_zip.py first.",
                "code": "zip_not_found",
            },
        )

    return FileResponse(
        path=str(zip_path),
        media_type="application/zip",
        filename="promptguard-extension.zip",
        headers={
            "Content-Disposition": 'attachment; filename="promptguard-extension.zip"',
            "Cache-Control": "no-store",
        },
    )
