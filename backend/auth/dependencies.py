"""FastAPI dependencies, session cookies, and CSRF protection for PromptGuard-AI Auth.

Phase 2 implementation:
- httpOnly + Secure + SameSite session cookie handling.
- Double-submit CSRF cookie token verification on state-changing endpoints.
- Current user resolution from JWT cookie or Authorization Bearer header.
- Audit event logging into data/platform.db.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
import json
import logging
import os
import secrets
from typing import Any
import uuid

from fastapi import Depends, HTTPException, Request, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from backend.auth.db import get_platform_db
from backend.auth.security import decode_access_token

logger = logging.getLogger("promptguard.auth.dependencies")

ACCESS_COOKIE_NAME = "pg_access"
REFRESH_COOKIE_NAME = "pg_refresh"
CSRF_COOKIE_NAME = "pg_csrf"
optional_bearer = HTTPBearer(auto_error=False)


def is_secure_cookie(request: Request | None = None) -> bool:
    """Check whether cookies should enforce the Secure flag."""
    env_secure = os.environ.get("PROMPTGUARD_COOKIE_SECURE", "").lower().strip()
    if env_secure in ("1", "true", "yes"):
        return True
    if env_secure in ("0", "false", "no"):
        return False

    # Auto-detect from request if available: plain HTTP on loopback must NEVER set Secure=True
    if request is not None:
        scheme = getattr(getattr(request, "url", None), "scheme", "http")
        host = getattr(getattr(request, "url", None), "hostname", "") or ""
        # Check proxy header
        proto = request.headers.get("x-forwarded-proto", "").lower().strip()
        if proto == "https" or scheme == "https":
            return True
        if host in ("127.0.0.1", "localhost", "::1", "0.0.0.0") or not host:
            return False

    # Default: true in production, false in development/test
    env_mode = os.environ.get("PROMPTGUARD_ENV", "development").lower().strip()
    return env_mode == "production"


def set_auth_cookies(
    response: Response,
    access_token: str,
    refresh_token: str,
    csrf_token: str,
    remember_me: bool = False,
    request: Request | None = None,
) -> None:
    """Set hardened HTTP-only access, refresh, and CSRF tokens."""
    secure = is_secure_cookie(request)
    # Access token expires in 15 minutes
    access_max_age = 15 * 60
    # Refresh token expires in 30 days if remember_me else 7 days
    refresh_max_age = (30 if remember_me else 7) * 24 * 60 * 60

    response.set_cookie(
        key=ACCESS_COOKIE_NAME,
        value=access_token,
        max_age=access_max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )

    response.set_cookie(
        key=REFRESH_COOKIE_NAME,
        value=refresh_token,
        max_age=refresh_max_age,
        httponly=True,
        secure=secure,
        samesite="lax",
        path="/",
    )

    # CSRF cookie is non-httpOnly so client-side JS can read and mirror it in X-CSRF-Token header
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf_token,
        max_age=refresh_max_age,
        httponly=False,
        secure=secure,
        samesite="lax",
        path="/",
    )


def clear_auth_cookies(response: Response, request: Request | None = None) -> None:
    """Remove authentication and CSRF cookies on logout."""
    secure = is_secure_cookie(request)
    response.delete_cookie(key=ACCESS_COOKIE_NAME, path="/", secure=secure, samesite="lax")
    response.delete_cookie(key=REFRESH_COOKIE_NAME, path="/", secure=secure, samesite="lax")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/", secure=secure, samesite="lax")


def verify_csrf_token(request: Request) -> None:
    """Verify double-submit CSRF cookie against X-CSRF-Token header for state-changing requests."""
    # Read CSRF cookie
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    # Read CSRF header
    header_token = request.headers.get("X-CSRF-Token") or request.headers.get("x-csrf-token")

    if not cookie_token or not header_token:
        raise HTTPException(
            status_code=403,
            detail={"error": "CSRF verification failed: missing CSRF token.", "code": "csrf_token_missing"},
        )

    if not hmac.compare_digest(cookie_token.encode("utf-8"), header_token.encode("utf-8")):
        raise HTTPException(
            status_code=403,
            detail={"error": "CSRF verification failed: invalid CSRF token.", "code": "csrf_token_invalid"},
        )


async def get_current_user(
    request: Request,
    bearer: HTTPAuthorizationCredentials | None = Depends(optional_bearer),
) -> dict[str, Any] | None:
    """Extract authenticated user from Authorization Bearer header or pg_access cookie."""
    token: str | None = None

    if bearer and bearer.credentials:
        token = bearer.credentials.strip()
    elif ACCESS_COOKIE_NAME in request.cookies:
        token = request.cookies[ACCESS_COOKIE_NAME].strip()

    if not token:
        return None

    payload = decode_access_token(token)
    if not payload:
        return None

    user_id = payload.get("sub")
    if not user_id:
        return None

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, email, username, avatar_data, role_title, bio, theme_preference,
                   full_name, is_verified, role, locked_until
            FROM users WHERE id = ?;
            """,
            (user_id,),
        )
        row = cur.fetchone()
        if not row:
            return None

        # Check account lockout
        locked_until = row["locked_until"]
        if locked_until:
            try:
                locked_dt = datetime.fromisoformat(locked_until)
                if datetime.now(timezone.utc) < locked_dt:
                    return None
            except Exception:
                pass

        return {
            "id": row["id"],
            "email": row["email"],
            "username": row["username"] or "",
            "avatar_data": row["avatar_data"],
            "role_title": row["role_title"] or "Security Analyst",
            "bio": row["bio"] or "",
            "theme_preference": row["theme_preference"] or "dark",
            "full_name": row["full_name"],
            "is_verified": bool(row["is_verified"]),
            "email_verified": bool(row["is_verified"]),
            "role": row["role"],
            "session_id": payload.get("session_id"),
        }


async def require_authenticated_user(
    current_user: dict[str, Any] | None = Depends(get_current_user),
) -> dict[str, Any]:
    """Dependency enforcing that request is made by a verified, authenticated user."""
    if not current_user:
        raise HTTPException(
            status_code=401,
            detail={"error": "Authentication required. Please sign in.", "code": "authentication_required"},
        )
    return current_user


def record_auth_audit_event(
    user_id: str | None,
    event: str,
    request: Request,
    details: dict[str, Any] | None = None,
) -> None:
    """Record an immutable authentication audit event into data/platform.db."""
    db = get_platform_db()
    client_ip = request.client.host if (request.client and request.client.host) else "127.0.0.1"
    user_agent = request.headers.get("user-agent", "Unknown")
    event_id = str(uuid.uuid4())
    now_iso = datetime.now(timezone.utc).isoformat()
    clean_details = json.dumps(details or {})

    try:
        with db._lock:
            cur = db._cursor()
            cur.execute(
                """
                INSERT INTO auth_audit_log (id, user_id, event, ip_address, user_agent, details, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?);
                """,
                (event_id, user_id, event, client_ip, user_agent, clean_details, now_iso),
            )
            db._conn.commit()
    except Exception as exc:
        logger.error("Failed to write to auth_audit_log: %s", exc)
