"""FastAPI Router for PromptGuard-AI Authentication, Sessions & 2FA.

Phase 2 implementation:
- Email/password registration, validation, Argon2id hashing, and email verification.
- Google OAuth 2.0 / OIDC with PKCE, state validation, and account linking.
- Persistent session management with httpOnly cookies, rotating refresh tokens, and reuse detection.
- Passwordless magic link sign-in.
- TOTP two-factor authentication (RFC 6238) with QR setup and single-use recovery codes.
- Profile, active session management, GDPR data export, and account deletion.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import io
import json
import logging
import re
import secrets
from typing import Any
import uuid

import httpx

from fastapi import APIRouter, Depends, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field, field_validator, model_validator

from backend.auth.db import get_platform_db
from backend.auth.dependencies import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
    clear_auth_cookies,
    get_current_user,
    is_secure_cookie,
    record_auth_audit_event,
    require_authenticated_user,
    set_auth_cookies,
    verify_csrf_token,
)
from backend.auth.mailer import DEV_MAIL_LOG, get_mailer
from backend.auth.oauth import get_oauth_service
from backend.auth.security import (
    create_access_token,
    generate_recovery_codes,
    generate_secure_token,
    generate_totp_qr_data_url,
    generate_totp_secret,
    hash_password,
    hash_token,
    parse_device_label,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)

logger = logging.getLogger("promptguard.auth.routes")
router = APIRouter(prefix="/api/auth", tags=["Authentication"])


# ── Pydantic Request Models & Helpers ────────────────────────────────────────

_EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")
_USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_.-]{3,30}$")


def generate_unique_username(db: Any, preferred: str | None, email: str) -> str:
    """Generate a clean, collision-free username for a user."""
    base = preferred.strip() if preferred else ""
    if not base or not _USERNAME_REGEX.match(base):
        raw = email.split("@")[0].lower()
        base = re.sub(r"[^a-zA-Z0-9_.-]", "", raw)
        if len(base) < 3:
            base = f"user_{base}"
    base = base[:24]

    cand = base
    counter = 1
    with db._lock:
        cur = db._cursor()
        while True:
            cur.execute("SELECT 1 FROM users WHERE username = ? COLLATE NOCASE;", (cand,))
            if not cur.fetchone():
                return cand
            cand = f"{base[:20]}_{counter}"
            counter += 1


MAX_AVATAR_BYTES = 10 * 1024 * 1024  # 10 MB


def validate_avatar_bytes(raw_bytes: bytes) -> str:
    """Validate magic bytes for PNG, JPEG, WebP only up to 10 MB. Reject SVG, HTML, scripts.
    Returns the MIME type string."""
    if len(raw_bytes) > MAX_AVATAR_BYTES:
        raise HTTPException(status_code=400, detail="Avatar image must not exceed 10 MB.")

    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Avatar image data cannot be empty.")

    # Check for text/XML/SVG/script injection vectors
    head_512 = raw_bytes[:512].lower()
    if (
        b"<svg" in head_512
        or b"<?xml" in head_512
        or b"<!doctype" in head_512
        or b"<html" in head_512
        or b"<script" in head_512
    ):
        raise HTTPException(status_code=400, detail="SVG and vector formats are strictly rejected for security.")

    # Check magic bytes
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if raw_bytes.startswith(b"RIFF") and len(raw_bytes) >= 12 and raw_bytes[8:12] == b"WEBP":
        return "image/webp"

    raise HTTPException(status_code=400, detail="Invalid image format. Only PNG, JPEG, and WebP raster images are allowed.")


def optimize_avatar_image(raw_bytes: bytes, mime: str = "image/png") -> tuple[str, bytes]:
    """Auto-orient, center-crop to 1:1, resize to 256x256, and compress to crisp WebP."""
    try:
        from PIL import Image, ImageOps
        with Image.open(io.BytesIO(raw_bytes)) as img:
            try:
                img = ImageOps.exif_transpose(img)
            except Exception:
                pass

            if img.mode not in ("RGB", "RGBA"):
                if "transparency" in img.info or img.mode in ("P", "LA"):
                    img = img.convert("RGBA")
                else:
                    img = img.convert("RGB")

            width, height = img.size
            min_dim = min(width, height)
            left = (width - min_dim) // 2
            top = (height - min_dim) // 2
            img_cropped = img.crop((left, top, left + min_dim, top + min_dim))
            img_resized = img_cropped.resize((256, 256), Image.Resampling.LANCZOS)

            buf = io.BytesIO()
            img_resized.save(buf, format="WEBP", quality=88, method=4)
            return "image/webp", buf.getvalue()
    except Exception as exc:
        logger.info("Image optimization passed through original format: %s", exc)
        return mime, raw_bytes


class RegisterRequest(BaseModel):
    email: str
    password: str
    full_name: str | None = None
    username: str | None = None

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        clean = v.strip().lower()
        if not _EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean

    @field_validator("username")
    @classmethod
    def validate_username_format(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            return None
        if not _USERNAME_REGEX.match(clean):
            raise ValueError("Username must be between 3 and 30 characters and contain only letters, numbers, underscores, dots, or hyphens.")
        return clean


class UpdateProfileRequest(BaseModel):
    full_name: str | None = None
    username: str | None = None
    role_title: str | None = None
    bio: str | None = None
    theme_preference: str | None = None
    organization: str | None = None
    timezone: str | None = None
    language_preference: str | None = None
    preferences_json: Any | None = None

    @field_validator("username")
    @classmethod
    def validate_update_username(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip()
        if not clean:
            return None
        if not _USERNAME_REGEX.match(clean):
            raise ValueError("Username must be between 3 and 30 characters and contain only letters, numbers, underscores, dots, or hyphens.")
        return clean

    @field_validator("theme_preference")
    @classmethod
    def validate_theme(cls, v: str | None) -> str | None:
        if v is None:
            return None
        clean = v.strip().lower()
        if clean not in ("dark", "light", "system"):
            raise ValueError("Theme must be 'dark', 'light', or 'system'.")
        return clean

    @field_validator("bio")
    @classmethod
    def validate_bio(cls, v: str | None) -> str | None:
        if v is None:
            return None
        if len(v) > 240:
            raise ValueError("Bio must not exceed 240 characters.")
        return v


class VerifyEmailRequest(BaseModel):
    token: str


class DevVerifyRequest(BaseModel):
    email: str | None = None
    username: str | None = None
    identifier: str | None = None


class LoginRequest(BaseModel):
    email: str
    password: str
    totp_code: str | None = None
    recovery_code: str | None = None
    remember_me: bool = False

    @model_validator(mode="before")
    @classmethod
    def normalize_identifier(cls, data: Any) -> Any:
        if isinstance(data, dict):
            ident = data.get("email") or data.get("identifier") or data.get("username")
            if ident is not None:
                data["email"] = str(ident).strip()
        return data

    @field_validator("email")
    @classmethod
    def validate_email_or_username(cls, v: str) -> str:
        clean = v.strip()
        if clean.startswith("@"):
            clean = clean.lstrip("@").strip()
        if "@" in clean:
            if not _EMAIL_REGEX.match(clean.lower()):
                raise ValueError("Invalid email format.")
            return clean.lower()
        if not _USERNAME_REGEX.match(clean):
            raise ValueError("Invalid username or email format. Usernames must be 3-30 characters (letters, numbers, _, -, .).")
        return clean


class MagicLinkRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        clean = v.strip().lower()
        if not _EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean


class VerifyMagicLinkRequest(BaseModel):
    token: str


class ForgotPasswordRequest(BaseModel):
    email: str

    @field_validator("email")
    @classmethod
    def validate_email_format(cls, v: str) -> str:
        clean = v.strip().lower()
        if not _EMAIL_REGEX.match(clean):
            raise ValueError("Invalid email format.")
        return clean


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


class ChangePasswordRequest(BaseModel):
    current_password: str | None = None
    new_password: str


class Verify2FARequest(BaseModel):
    code: str


class Disable2FARequest(BaseModel):
    password: str | None = None


class DeleteAccountRequest(BaseModel):
    password: str | None = None


# ── Helper Utilities ─────────────────────────────────────────────────────────

def _get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return str(request.client.host)
    return "127.0.0.1"


def _create_user_session(
    user_id: str,
    email: str,
    role: str,
    request: Request,
    response: Response,
    remember_me: bool = False,
) -> tuple[str, str, str]:
    """Create a new session, persist refresh token hash, and set hardened cookies."""
    db = get_platform_db()
    session_id = str(uuid.uuid4())
    raw_refresh = generate_secure_token(48)
    refresh_hash = hash_token(raw_refresh)
    csrf_token = generate_secure_token(32)

    now = datetime.now(timezone.utc)
    duration_days = 30 if remember_me else 7
    expires_at = now + timedelta(days=duration_days)

    client_ip = _get_client_ip(request)
    user_agent = request.headers.get("user-agent", "Unknown")
    device_label = parse_device_label(user_agent)

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            INSERT INTO sessions (
                id, user_id, refresh_token_hash, ip_address, user_agent,
                device_label, is_remember_me, created_at, last_used_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (
                session_id, user_id, refresh_hash, client_ip, user_agent,
                device_label, int(remember_me), now.isoformat(), now.isoformat(),
                expires_at.isoformat(),
            ),
        )
        db._conn.commit()

    access_token = create_access_token(
        user_id=user_id,
        email=email,
        role=role,
        session_id=session_id,
        expires_minutes=15,
    )

    set_auth_cookies(
        response=response,
        access_token=access_token,
        refresh_token=raw_refresh,
        csrf_token=csrf_token,
        remember_me=remember_me,
        request=request,
    )

    return session_id, access_token, csrf_token


def get_request_origin(request: Request) -> str:
    """Return the normalized scheme and host origin for the incoming request."""
    import os
    env_base = os.environ.get("PROMPTGUARD_BASE_URL", "").strip().rstrip("/")
    if env_base:
        return env_base

    forwarded_host = request.headers.get("x-forwarded-host")
    host = forwarded_host or request.headers.get("host") or getattr(request.url, "netloc", "")
    proto = request.headers.get("x-forwarded-proto", "").lower().strip()
    scheme = "https" if proto == "https" or request.url.scheme == "https" else "http"

    if host:
        return f"{scheme}://{host}"
    return str(request.base_url).rstrip("/")


# ── CSRF & Dev Utilities ─────────────────────────────────────────────────────

@router.get("/csrf")
async def get_csrf_token(request: Request, response: Response) -> dict[str, Any]:
    """Return or issue double-submit CSRF cookie token."""
    token = request.cookies.get(CSRF_COOKIE_NAME)
    if not token:
        token = secrets.token_hex(32)
        secure = is_secure_cookie(request)
        response.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=token,
            max_age=7 * 24 * 60 * 60,
            httponly=False,
            secure=secure,
            samesite="lax",
            path="/",
        )
    return {"status": "success", "csrf_token": token}


@router.get("/dev/latest-link")
@router.get("/dev/inbox")
async def get_dev_inbox(request: Request, to: str | None = None) -> dict[str, Any]:
    """Localhost-only dev inbox returning the latest verification or sign-in link from data/dev_mail.log."""
    mailer = get_mailer()
    if mailer.is_smtp_configured:
        raise HTTPException(status_code=404, detail="Dev inbox is disabled when real SMTP is configured.")

    client_ip = request.client.host if request.client else ""
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=404, detail="Dev inbox is restricted to local development.")

    if not DEV_MAIL_LOG.exists():
        return {"status": "success", "has_mail": False, "latest": None, "message": "No dev emails logged yet."}

    try:
        content = DEV_MAIL_LOG.read_text(encoding="utf-8")
        raw_blocks = content.split("=" * 70)
        parsed: list[dict[str, str]] = []
        for blk in reversed(raw_blocks):
            blk_s = blk.strip()
            if not blk_s or "TIMESTAMP:" not in blk_s:
                continue
            entry: dict[str, str] = {}
            for line in blk_s.splitlines():
                if line.startswith("TIMESTAMP:"):
                    entry["timestamp"] = line.replace("TIMESTAMP:", "").strip()
                elif line.startswith("TO:"):
                    entry["to"] = line.replace("TO:", "").strip()
                elif line.startswith("SUBJECT:"):
                    entry["subject"] = line.replace("SUBJECT:", "").strip()
                elif line.startswith("URL:"):
                    entry["url"] = line.replace("URL:", "").strip()
            if entry.get("url") and entry["url"] != "N/A":
                parsed.append(entry)

        latest = None
        if to:
            to_clean = to.strip().lower()
            for item in parsed:
                if item.get("to", "").lower() == to_clean:
                    latest = item
                    break
        if not latest and parsed:
            latest = parsed[0]

        return {
            "status": "success",
            "has_mail": bool(latest),
            "latest": latest,
            "url": latest["url"] if latest else None,
        }
    except Exception as exc:
        logger.warning("Failed to parse dev_mail.log: %s", exc)
        return {"status": "success", "has_mail": False, "latest": None, "error": str(exc)}


@router.post("/dev/verify-local")
async def dev_verify_local(request: Request, payload: DevVerifyRequest | None = None) -> dict[str, Any]:
    """Loopback-only endpoint to instantly verify any local account without requiring SMTP."""
    mailer = get_mailer()
    if mailer.is_smtp_configured:
        raise HTTPException(status_code=404, detail="Dev verification is disabled when real SMTP is configured.")

    client_ip = request.client.host if request.client else ""
    if client_ip not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(status_code=404, detail="Dev verification is restricted to local development.")

    ident = ""
    if payload:
        ident = (payload.email or payload.identifier or payload.username or "").strip()
    if not ident:
        ident = (request.query_params.get("email") or request.query_params.get("identifier") or request.query_params.get("username") or "").strip()

    if ident.startswith("@"):
        ident = ident.lstrip("@").strip()

    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        user = None
        if ident:
            cur.execute(
                "SELECT id, email, username, is_verified FROM users WHERE email = ? COLLATE NOCASE OR username = ? COLLATE NOCASE;",
                (ident.lower(), ident),
            )
            user = cur.fetchone()
        else:
            cur.execute("SELECT id, email, username, is_verified FROM users WHERE is_verified = 0 ORDER BY created_at DESC LIMIT 1;")
            user = cur.fetchone()
            if not user:
                cur.execute("SELECT id, email, username, is_verified FROM users ORDER BY created_at DESC LIMIT 1;")
                user = cur.fetchone()

        if not user:
            raise HTTPException(status_code=404, detail="No matching user found to verify.")

        cur.execute("UPDATE users SET is_verified = 1, updated_at = ? WHERE id = ?;", (now_iso, user["id"]))
        cur.execute("UPDATE verification_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL;", (now_iso, user["id"]))
        db._conn.commit()

        record_auth_audit_event(user["id"], "dev_verify_local", request, {"email": user["email"]})

    return {
        "status": "success",
        "message": f"Account {user['email']} (username: @{user['username']}) successfully verified!",
        "user_id": user["id"],
        "email": user["email"],
        "username": user["username"],
        "is_verified": True,
    }


# ── Registration & Verification Endpoints ────────────────────────────────────

@router.post("/register", status_code=201)
async def register_user(payload: RegisterRequest, request: Request) -> dict[str, Any]:
    """Register new user with email and strong password."""
    # 1. Validate password strength
    valid_pwd, pwd_error = validate_password_strength(payload.password)
    if not valid_pwd:
        raise HTTPException(status_code=400, detail={"error": pwd_error, "code": "weak_password"})

    db = get_platform_db()
    clean_email = payload.email.lower().strip()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id FROM users WHERE email = ?;", (clean_email,))
        existing = cur.fetchone()

        if existing:
            # Generic response to prevent user enumeration
            record_auth_audit_event(None, "register_duplicate_attempt", request, {"email": clean_email})
            return {
                "status": "success",
                "message": "If this email is not already registered, a verification link has been sent.",
            }

        # Check username uniqueness or auto-generate collision-free handle
        assigned_username = None
        if payload.username:
            clean_username = payload.username.strip()
            cur.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE;", (clean_username,))
            if cur.fetchone():
                raise HTTPException(status_code=409, detail="Username is already taken.")
            assigned_username = clean_username
        else:
            assigned_username = generate_unique_username(db, None, clean_email)

        user_id = str(uuid.uuid4())
        pwd_hash = hash_password(payload.password)

        cur.execute(
            """
            INSERT INTO users (id, email, username, password_hash, full_name, is_verified, role, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 0, 'user', ?, ?);
            """,
            (user_id, clean_email, assigned_username, pwd_hash, (payload.full_name or "").strip(), now_iso, now_iso),
        )

        # Generate single-use verification token (24 hours expiry)
        raw_token = generate_secure_token(32)
        token_hash = hash_token(raw_token)
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat()

        cur.execute(
            """
            INSERT INTO verification_tokens (id, user_id, token_hash, token_type, expires_at, created_at)
            VALUES (?, ?, ?, 'email_verification', ?, ?);
            """,
            (str(uuid.uuid4()), user_id, token_hash, expires_at, now_iso),
        )
        db._conn.commit()

    # Deliver verification email
    base_url = get_request_origin(request)
    verify_url = f"{base_url}/auth/verify-email?token={raw_token}"
    get_mailer().send_verification_email(clean_email, verify_url)

    record_auth_audit_event(user_id, "register_success", request, {"email": clean_email})
    return {
        "status": "success",
        "message": "Registration successful. Please check your email to verify your account.",
    }


@router.post("/verify-email")
async def verify_email(payload: VerifyEmailRequest, request: Request) -> dict[str, Any]:
    """Verify email address using expiring single-use verification token."""
    raw_token = payload.token.strip()
    if not raw_token:
        raise HTTPException(status_code=400, detail={"error": "Verification token is required.", "code": "token_required"})

    token_hash = hash_token(raw_token)
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, user_id, expires_at, used_at FROM verification_tokens
            WHERE token_hash = ? AND token_type = 'email_verification';
            """,
            (token_hash,),
        )
        row = cur.fetchone()

        if not row or row["used_at"] is not None:
            raise HTTPException(status_code=400, detail={"error": "Invalid or expired verification link.", "code": "invalid_token"})

        if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
            raise HTTPException(status_code=400, detail={"error": "Verification link has expired.", "code": "expired_token"})

        # Mark token used and user verified
        cur.execute("UPDATE verification_tokens SET used_at = ? WHERE id = ?;", (now_iso, row["id"]))
        cur.execute("UPDATE users SET is_verified = 1, updated_at = ? WHERE id = ?;", (now_iso, row["user_id"]))
        db._conn.commit()

        record_auth_audit_event(row["user_id"], "email_verified", request)

    return {"status": "success", "message": "Email verified successfully. You can now sign in."}


# ── Sign In & Session Endpoints ──────────────────────────────────────────────

@router.post("/login")
async def login_user(payload: LoginRequest, request: Request, response: Response) -> dict[str, Any]:
    """Authenticate user with email/password, verify 2FA if enabled, and issue session."""
    db = get_platform_db()
    ident = payload.email.strip()
    now = datetime.now(timezone.utc)

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, email, username, avatar_data, role_title, bio, theme_preference,
                   password_hash, full_name, is_verified, role,
                   failed_login_attempts, locked_until
            FROM users WHERE email = ? COLLATE NOCASE OR username = ? COLLATE NOCASE;
            """,
            (ident.lower(), ident),
        )
        user = cur.fetchone()

        # Check account lockout
        if user and user["locked_until"]:
            try:
                locked_dt = datetime.fromisoformat(user["locked_until"])
                if now < locked_dt:
                    retry_sec = int((locked_dt - now).total_seconds())
                    raise HTTPException(
                        status_code=423,
                        detail={
                            "error": f"Account temporarily locked due to failed attempts. Try again in {max(1, retry_sec // 60)} minutes.",
                            "code": "account_locked",
                            "retry_after": retry_sec,
                        },
                    )
            except HTTPException:
                raise
            except Exception:
                pass

        # Verify password (with constant-time equalized dummy fallback)
        hashed_pwd = user["password_hash"] if user else None
        pwd_matches = verify_password(payload.password, hashed_pwd)

        if not user or not pwd_matches:
            if user:
                fails = user["failed_login_attempts"] + 1
                lock_until_str = None
                if fails >= 5:
                    lock_until_str = (now + timedelta(minutes=15)).isoformat()
                    cur.execute(
                        "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?;",
                        (fails, lock_until_str, user["id"]),
                    )
                    db._conn.commit()
                    record_auth_audit_event(user["id"], "account_lockout", request, {"attempts": fails})
                    record_auth_audit_event(user["id"], "login_failed", request)
                    raise HTTPException(
                        status_code=423,
                        detail={
                            "error": "Account temporarily locked due to failed attempts. Try again in 15 minutes.",
                            "code": "account_locked",
                            "retry_after": 900,
                        },
                    )

                cur.execute(
                    "UPDATE users SET failed_login_attempts = ?, locked_until = ? WHERE id = ?;",
                    (fails, lock_until_str, user["id"]),
                )
                db._conn.commit()
                record_auth_audit_event(user["id"], "login_failed", request)

            raise HTTPException(
                status_code=401,
                detail={"error": "Invalid email or password.", "code": "invalid_credentials"},
            )

        # Reset failed attempts upon successful password match
        cur.execute(
            "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = ?;",
            (user["id"],),
        )

        # Check Two-Factor Authentication
        cur.execute("SELECT totp_secret, recovery_codes_hash, is_enabled FROM two_factor_auth WHERE user_id = ?;", (user["id"],))
        tfa = cur.fetchone()

        if tfa and tfa["is_enabled"]:
            if not payload.totp_code and not payload.recovery_code:
                return {
                    "status": "2fa_required",
                    "two_factor_required": True,
                    "message": "Two-factor authentication code required.",
                }

            if payload.totp_code:
                if not verify_totp_code(tfa["totp_secret"], payload.totp_code):
                    record_auth_audit_event(user["id"], "2fa_failed_totp", request)
                    raise HTTPException(status_code=401, detail={"error": "Invalid 2FA code.", "code": "invalid_2fa_code"})
            elif payload.recovery_code:
                rec_hash = hash_token(payload.recovery_code)
                try:
                    hashed_codes = json.loads(tfa["recovery_codes_hash"])
                except Exception:
                    hashed_codes = []

                if rec_hash not in hashed_codes:
                    record_auth_audit_event(user["id"], "2fa_failed_recovery_code", request)
                    raise HTTPException(status_code=401, detail={"error": "Invalid recovery code.", "code": "invalid_recovery_code"})

                # Consume single-use recovery code
                hashed_codes.remove(rec_hash)
                cur.execute(
                    "UPDATE two_factor_auth SET recovery_codes_hash = ?, updated_at = ? WHERE user_id = ?;",
                    (json.dumps(hashed_codes), now.isoformat(), user["id"]),
                )
                record_auth_audit_event(user["id"], "2fa_recovery_code_used", request)

        db._conn.commit()

    # Create session and set hardened cookies
    session_id, access_token, csrf_token = _create_user_session(
        user_id=user["id"],
        email=user["email"],
        role=user["role"],
        request=request,
        response=response,
        remember_me=payload.remember_me,
    )

    record_auth_audit_event(user["id"], "login_success", request, {"session_id": session_id})

    return {
        "status": "success",
        "user": {
            "id": user["id"],
            "email": user["email"],
            "username": user["username"] or "",
            "avatar_data": user["avatar_data"],
            "role_title": user["role_title"] or "Security Analyst",
            "bio": user["bio"] or "",
            "theme_preference": user["theme_preference"] or "dark",
            "full_name": user["full_name"],
            "is_verified": bool(user["is_verified"]),
            "role": user["role"],
        },
        "csrf_token": csrf_token,
    }


# ── Passwordless Magic Link Endpoints ────────────────────────────────────────

@router.post("/magic-link/request")
@router.post("/magic-link")
async def request_magic_link(payload: MagicLinkRequest, request: Request) -> dict[str, Any]:
    """Send one-time passwordless sign-in link."""
    clean_email = payload.email.lower().strip()
    db = get_platform_db()
    now = datetime.now(timezone.utc)

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id FROM users WHERE email = ?;", (clean_email,))
        user = cur.fetchone()

        if not user:
            user_id = str(uuid.uuid4())
            assigned_username = generate_unique_username(db, None, clean_email)
            cur.execute(
                """
                INSERT INTO users (id, email, username, password_hash, is_verified, role, created_at, updated_at)
                VALUES (?, ?, ?, NULL, 0, 'user', ?, ?);
                """,
                (user_id, clean_email, assigned_username, now.isoformat(), now.isoformat()),
            )
            user = {"id": user_id}

        raw_token = generate_secure_token(32)
        token_hash = hash_token(raw_token)
        expires_at = (now + timedelta(minutes=15)).isoformat()

        cur.execute(
            """
            INSERT INTO verification_tokens (id, user_id, token_hash, token_type, expires_at, created_at)
            VALUES (?, ?, ?, 'magic_link', ?, ?);
            """,
            (str(uuid.uuid4()), user["id"], token_hash, expires_at, now.isoformat()),
        )
        db._conn.commit()

        base_url = get_request_origin(request)
        magic_url = f"{base_url}/auth/magic-link?token={raw_token}"
        get_mailer().send_magic_link_email(clean_email, magic_url)
        record_auth_audit_event(user["id"], "magic_link_sent", request)

    return {
        "status": "success",
        "message": "If an account exists with this email, a sign-in link has been sent.",
    }


@router.post("/magic-link/verify")
async def verify_magic_link(payload: VerifyMagicLinkRequest, request: Request, response: Response) -> dict[str, Any]:
    """Authenticate using single-use magic link token."""
    raw_token = payload.token.strip()
    token_hash = hash_token(raw_token)
    db = get_platform_db()
    now = datetime.now(timezone.utc)

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT vt.id, vt.user_id, vt.expires_at, vt.used_at,
                   u.email, u.full_name, u.is_verified, u.role
            FROM verification_tokens vt
            JOIN users u ON vt.user_id = u.id
            WHERE vt.token_hash = ? AND vt.token_type = 'magic_link';
            """,
            (token_hash,),
        )
        row = cur.fetchone()

        if not row or row["used_at"] is not None:
            raise HTTPException(status_code=400, detail={"error": "Invalid or expired sign-in link.", "code": "invalid_magic_link"})

        if datetime.fromisoformat(row["expires_at"]) < now:
            raise HTTPException(status_code=400, detail={"error": "Sign-in link has expired.", "code": "expired_magic_link"})

        cur.execute("UPDATE verification_tokens SET used_at = ? WHERE id = ?;", (now.isoformat(), row["id"]))
        # Automatically mark verified if signing in via verified magic link email
        cur.execute("UPDATE users SET is_verified = 1, updated_at = ? WHERE id = ?;", (now.isoformat(), row["user_id"]))
        db._conn.commit()

    session_id, access_token, csrf_token = _create_user_session(
        user_id=row["user_id"],
        email=row["email"],
        role=row["role"],
        request=request,
        response=response,
        remember_me=True,
    )

    record_auth_audit_event(row["user_id"], "magic_link_login_success", request, {"session_id": session_id})

    return {
        "status": "success",
        "user": {
            "id": row["user_id"],
            "email": row["email"],
            "full_name": row["full_name"],
            "is_verified": True,
            "role": row["role"],
        },
        "csrf_token": csrf_token,
    }


# ── Google OAuth Endpoints ───────────────────────────────────────────────────

@router.get("/oauth/status")
@router.get("/google/status")
async def get_google_auth_status(request: Request) -> dict[str, Any]:
    """Report whether Google OAuth is configured, along with dynamic callback URL."""
    oauth_svc = get_oauth_service()
    origin = get_request_origin(request)
    callback_url = f"{origin}/api/auth/google/callback"
    return {
        "status": "success",
        "configured": oauth_svc.is_configured,
        "google_configured": oauth_svc.is_configured,
        "callback_url": callback_url,
    }


@router.get("/oauth/google")
@router.get("/google")
async def start_google_oauth_get(request: Request) -> Any:
    """Handle direct GET navigation for Google OAuth sign-in.
    Redirects to Google PKCE consent URL if configured, or /auth/login?oauth=google_unconfigured if not."""
    oauth_svc = get_oauth_service()
    origin = get_request_origin(request)
    callback_url = f"{origin}/api/auth/google/callback"

    if not oauth_svc.is_configured:
        accept = request.headers.get("accept", "").lower()
        if "application/json" in accept and "text/html" not in accept:
            return JSONResponse(
                status_code=503,
                content={
                    "error": "Google OAuth is not configured on this server.",
                    "code": "google_oauth_not_configured",
                    "redirect": "/auth/login?oauth=google_unconfigured",
                },
            )
        return RedirectResponse(url="/auth/login?oauth=google_unconfigured", status_code=302)

    auth_url, state = oauth_svc.generate_authorization_url(redirect_uri=callback_url)
    if not auth_url:
        return RedirectResponse(url="/auth/login?oauth=google_unconfigured", status_code=302)

    return RedirectResponse(url=auth_url, status_code=302)


@router.post("/oauth/google")
@router.post("/google/start")
async def start_google_oauth(request: Request) -> dict[str, Any]:
    """Initiate PKCE Google OAuth flow and return authorization URL."""
    oauth_svc = get_oauth_service()
    origin = get_request_origin(request)
    callback_url = f"{origin}/api/auth/google/callback"

    if not oauth_svc.is_configured:
        raise HTTPException(
            status_code=503,
            detail={"error": "Google OAuth is not configured on this server.", "code": "google_oauth_not_configured"},
        )

    auth_url, state = oauth_svc.generate_authorization_url(redirect_uri=callback_url)
    if not auth_url:
        raise HTTPException(
            status_code=503,
            detail={"error": "Google OAuth is not configured on this server.", "code": "google_oauth_not_configured"},
        )
    return {"url": auth_url, "state": state}


@router.get("/oauth/google/callback")
@router.get("/google/callback")
async def google_oauth_callback(
    request: Request,
    response: Response,
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
) -> Any:
    """Handle Google OAuth authorization callback, exchange code, link account, and sign in."""
    if error or not code or not state:
        logger.warning("Google OAuth error in callback: %s", error or "missing parameters")
        return RedirectResponse(url="/auth/login?error=oauth_cancelled")

    origin = get_request_origin(request)
    callback_url = f"{origin}/api/auth/google/callback"

    user_info, err = await get_oauth_service().exchange_code_for_user(code, state, redirect_uri=callback_url)
    if err or not user_info:
        logger.error("OAuth exchange failed: %s", err)
        return RedirectResponse(url=f"/auth/login?error={err or 'oauth_failed'}")

    google_sub = user_info["sub"]
    google_email = str(user_info["email"]).lower().strip()
    google_name = str(user_info.get("name") or "").strip()
    google_picture = user_info.get("picture")
    now_iso = datetime.now(timezone.utc).isoformat()

    # Safely fetch Google avatar if present (try/except: failure NEVER blocks login)
    google_avatar_uri = None
    if google_picture:
        try:
            async with httpx.AsyncClient(timeout=4.0) as pic_client:
                pic_res = await pic_client.get(google_picture)
                if pic_res.status_code == 200 and len(pic_res.content) <= 10 * 1024 * 1024:
                    raw_pic = pic_res.content
                    p_mime = validate_avatar_bytes(raw_pic)
                    p_out_mime, p_opt = optimize_avatar_image(raw_pic, p_mime)
                    google_avatar_uri = f"data:{p_out_mime};base64,{base64.b64encode(p_opt).decode('ascii')}"
        except Exception as pic_err:
            logger.info("Optional Google avatar fetch skipped: %s", pic_err)

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()

        # 1. Check if OAuth account is already linked
        cur.execute(
            """
            SELECT oa.user_id, u.email, u.full_name, u.role, u.is_verified, u.username, u.avatar_data
            FROM oauth_accounts oa
            JOIN users u ON oa.user_id = u.id
            WHERE oa.provider = 'google' AND oa.provider_user_id = ?;
            """,
            (google_sub,),
        )
        existing_oauth = cur.fetchone()

        if existing_oauth:
            user_id = existing_oauth["user_id"]
            user_email = existing_oauth["email"]
            user_role = existing_oauth["role"]
            if google_avatar_uri and not existing_oauth["avatar_data"]:
                cur.execute("UPDATE users SET avatar_data = ?, updated_at = ? WHERE id = ?;", (google_avatar_uri, now_iso, user_id))
        else:
            # 2. Check if a local user exists with the same verified email (Account Linking)
            cur.execute("SELECT id, email, full_name, role, is_verified, username, avatar_data FROM users WHERE email = ? COLLATE NOCASE;", (google_email,))
            existing_user = cur.fetchone()

            if existing_user:
                # Link Google identity to existing local user
                user_id = existing_user["id"]
                user_email = existing_user["email"]
                user_role = existing_user["role"]

                cur.execute(
                    """
                    INSERT INTO oauth_accounts (id, user_id, provider, provider_user_id, email, created_at)
                    VALUES (?, ?, 'google', ?, ?, ?);
                    """,
                    (str(uuid.uuid4()), user_id, google_sub, google_email, now_iso),
                )
                updates = ["is_verified = 1", "updated_at = ?"]
                params = [now_iso]
                if google_name and not existing_user.get("full_name"):
                    updates.append("full_name = ?")
                    params.append(google_name)
                if google_avatar_uri and not existing_user.get("avatar_data"):
                    updates.append("avatar_data = ?")
                    params.append(google_avatar_uri)
                if not existing_user.get("username"):
                    assigned_un = generate_unique_username(db, google_name, google_email)
                    updates.append("username = ?")
                    params.append(assigned_un)
                params.append(user_id)
                cur.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?;", tuple(params))
            else:
                # 3. Create new user via Google Sign-In
                user_id = str(uuid.uuid4())
                user_email = google_email
                user_role = "user"
                assigned_username = generate_unique_username(db, google_name, google_email)
                secure_rand_pwd = secrets.token_urlsafe(32)
                rand_pwd_hash = hash_password(secure_rand_pwd)
                full_display_name = google_name or google_email.split("@")[0]

                cur.execute(
                    """
                    INSERT INTO users (
                        id, email, username, password_hash, full_name, avatar_data,
                        role_title, bio, theme_preference, organization, timezone, language_preference, preferences_json,
                        is_verified, role, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, 'Security Analyst', '', 'dark', '', 'Asia/Dhaka', 'en', '{"has_set_password": false}', 1, 'user', ?, ?);
                    """,
                    (user_id, google_email, assigned_username, rand_pwd_hash, full_display_name, google_avatar_uri, now_iso, now_iso),
                )
                cur.execute(
                    """
                    INSERT INTO oauth_accounts (id, user_id, provider, provider_user_id, email, created_at)
                    VALUES (?, ?, 'google', ?, ?, ?);
                    """,
                    (str(uuid.uuid4()), user_id, google_sub, google_email, now_iso),
                )

        db._conn.commit()

    # Create session and set cookies, redirect to / so GET /api/auth/me displays profile and user chip!
    redirect_resp = RedirectResponse(url="/", status_code=302)
    session_id, access_token, csrf_token = _create_user_session(
        user_id=user_id,
        email=user_email,
        role=user_role,
        request=request,
        response=redirect_resp,
        remember_me=True,
    )

    record_auth_audit_event(user_id, "google_login_success", request, {"session_id": session_id})
    return redirect_resp


# ── Refresh Token Rotation & Session Invalidation ────────────────────────────

@router.post("/refresh")
async def refresh_session_token(request: Request, response: Response) -> dict[str, Any]:
    """Rotate refresh token and issue fresh short-lived access token with reuse detection."""
    # Read refresh token from pg_refresh cookie or request body
    raw_refresh = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw_refresh:
        try:
            body = await request.json()
            raw_refresh = body.get("refresh_token")
        except Exception:
            raw_refresh = None

    if not raw_refresh:
        raise HTTPException(
            status_code=401,
            detail={"error": "Refresh token is missing.", "code": "missing_refresh_token"},
        )

    refresh_hash = hash_token(raw_refresh)
    now = datetime.now(timezone.utc)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT s.id, s.user_id, s.expires_at, s.revoked_at, s.is_remember_me,
                   u.email, u.role, u.locked_until
            FROM sessions s
            JOIN users u ON s.user_id = u.id
            WHERE s.refresh_token_hash = ?;
            """,
            (refresh_hash,),
        )
        session = cur.fetchone()

        if not session:
            # Check if this token was previously rotated -> REUSE ATTACK!
            cur.execute("SELECT user_id FROM rotated_refresh_tokens WHERE token_hash = ?;", (refresh_hash,))
            rotated = cur.fetchone()
            if rotated:
                user_id = rotated["user_id"]
                cur.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ?;", (now.isoformat(), user_id))
                db._conn.commit()
                clear_auth_cookies(response)
                record_auth_audit_event(user_id, "refresh_token_reuse_detected", request)
                logger.warning("SECURITY ALERT: Refresh token reuse detected for user %s. All sessions revoked.", user_id)
                raise HTTPException(
                    status_code=401,
                    detail={"error": "Session security violation: token reuse detected. All sessions revoked.", "code": "token_reuse_detected"},
                )

            # Unknown refresh token
            clear_auth_cookies(response)
            raise HTTPException(
                status_code=401,
                detail={"error": "Invalid refresh token.", "code": "invalid_refresh_token"},
            )

        # REUSE DETECTION: If token was already revoked, invalidate ALL sessions for this user!
        if session["revoked_at"] is not None:
            user_id = session["user_id"]
            cur.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ?;", (now.isoformat(), user_id))
            db._conn.commit()
            clear_auth_cookies(response)
            record_auth_audit_event(user_id, "refresh_token_reuse_detected", request)
            logger.warning("SECURITY ALERT: Refresh token reuse detected for user %s. All sessions revoked.", user_id)
            raise HTTPException(
                status_code=401,
                detail={"error": "Session security violation: token reuse detected. All sessions revoked.", "code": "token_reuse_detected"},
            )

        # Check expiration
        if datetime.fromisoformat(session["expires_at"]) < now:
            cur.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?;", (now.isoformat(), session["id"]))
            db._conn.commit()
            clear_auth_cookies(response)
            raise HTTPException(
                status_code=401,
                detail={"error": "Session expired. Please sign in again.", "code": "session_expired"},
            )

        # ROTATION: Record old refresh token hash in rotated_refresh_tokens, generate new token
        cur.execute(
            """
            INSERT OR REPLACE INTO rotated_refresh_tokens (token_hash, session_id, user_id, rotated_at)
            VALUES (?, ?, ?, ?);
            """,
            (refresh_hash, session["id"], session["user_id"], now.isoformat()),
        )
        new_refresh = generate_secure_token(48)
        new_refresh_hash = hash_token(new_refresh)
        new_csrf = generate_secure_token(32)

        cur.execute(
            "UPDATE sessions SET refresh_token_hash = ?, last_used_at = ? WHERE id = ?;",
            (new_refresh_hash, now.isoformat(), session["id"]),
        )
        db._conn.commit()

        new_access = create_access_token(
            user_id=session["user_id"],
            email=session["email"],
            role=session["role"],
            session_id=session["id"],
            expires_minutes=15,
        )

        set_auth_cookies(
            response=response,
            access_token=new_access,
            refresh_token=new_refresh,
            csrf_token=new_csrf,
            remember_me=bool(session["is_remember_me"]),
            request=request,
        )

        record_auth_audit_event(session["user_id"], "session_refreshed", request, {"session_id": session["id"]})

    return {"status": "success", "csrf_token": new_csrf}


@router.post("/logout")
async def logout_user(
    request: Request,
    response: Response,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Revoke current session and clear auth cookies."""
    verify_csrf_token(request)
    session_id = current_user.get("session_id")
    if session_id:
        db = get_platform_db()
        now_iso = datetime.now(timezone.utc).isoformat()
        with db._lock:
            cur = db._cursor()
            cur.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?;", (now_iso, session_id))
            db._conn.commit()
        record_auth_audit_event(current_user["id"], "logout", request, {"session_id": session_id})

    clear_auth_cookies(response, request=request)
    return {"status": "success", "message": "Signed out successfully."}


@router.post("/logout-all")
@router.post("/sessions/revoke-all")
async def logout_all_devices(
    request: Request,
    response: Response,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Revoke all active sessions for current user across all devices."""
    verify_csrf_token(request)
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        cur.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ?;", (now_iso, current_user["id"]))
        db._conn.commit()

    clear_auth_cookies(response, request=request)
    record_auth_audit_event(current_user["id"], "logout_all_devices", request)
    return {"status": "success", "message": "Signed out from all devices."}


# ── Password Reset Endpoints ─────────────────────────────────────────────────

@router.post("/forgot-password")
async def forgot_password(payload: ForgotPasswordRequest, request: Request) -> dict[str, Any]:
    """Initiate password reset flow; generic response prevents user enumeration."""
    clean_email = payload.email.lower().strip()
    db = get_platform_db()
    now = datetime.now(timezone.utc)

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id FROM users WHERE email = ?;", (clean_email,))
        user = cur.fetchone()

        if user:
            raw_token = generate_secure_token(32)
            token_hash = hash_token(raw_token)
            expires_at = (now + timedelta(hours=1)).isoformat()

            cur.execute(
                """
                INSERT INTO verification_tokens (id, user_id, token_hash, token_type, expires_at, created_at)
                VALUES (?, ?, ?, 'password_reset', ?, ?);
                """,
                (str(uuid.uuid4()), user["id"], token_hash, expires_at, now.isoformat()),
            )
            db._conn.commit()

            base_url = get_request_origin(request)
            reset_url = f"{base_url}/auth/reset-password?token={raw_token}"
            mailer = get_mailer()
            mailer.send_password_reset_email(clean_email, reset_url)
            record_auth_audit_event(user["id"], "password_reset_requested", request)

            if not getattr(mailer, "is_smtp_configured", False):
                return {
                    "status": "success",
                    "message": "Password reset link generated (Local Dev Mode).",
                    "reset_url": reset_url,
                    "dev_mode": True,
                }

    return {
        "status": "success",
        "message": "If an account exists with this email, password reset instructions have been sent.",
    }


@router.post("/reset-password")
async def reset_password(payload: ResetPasswordRequest, request: Request) -> dict[str, Any]:
    """Reset password using token and invalidate all existing sessions."""
    valid_pwd, pwd_error = validate_password_strength(payload.new_password)
    if not valid_pwd:
        raise HTTPException(status_code=400, detail={"error": pwd_error, "code": "weak_password"})

    token_hash = hash_token(payload.token.strip())
    now = datetime.now(timezone.utc)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, user_id, expires_at, used_at FROM verification_tokens
            WHERE token_hash = ? AND token_type = 'password_reset';
            """,
            (token_hash,),
        )
        row = cur.fetchone()

        if not row or row["used_at"] is not None:
            raise HTTPException(status_code=400, detail={"error": "Invalid or expired password reset link.", "code": "invalid_reset_token"})

        if datetime.fromisoformat(row["expires_at"]) < now:
            raise HTTPException(status_code=400, detail={"error": "Password reset link has expired.", "code": "expired_reset_token"})

        new_hash = hash_password(payload.new_password)
        now_iso = now.isoformat()

        # Update password, mark token used, invalidate ALL active sessions
        cur.execute("UPDATE users SET password_hash = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?;", (new_hash, now_iso, row["user_id"]))
        cur.execute("UPDATE verification_tokens SET used_at = ? WHERE id = ?;", (now_iso, row["id"]))
        cur.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ?;", (now_iso, row["user_id"]))
        db._conn.commit()

        record_auth_audit_event(row["user_id"], "password_reset_completed", request)

    return {"status": "success", "message": "Password reset successfully. You can now sign in with your new password."}


# ── Active Sessions Management ───────────────────────────────────────────────

@router.get("/sessions")
async def list_active_sessions(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """List active sessions for current user."""
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    current_sess_id = current_user.get("session_id")

    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, ip_address, user_agent, device_label, created_at, last_used_at, expires_at
            FROM sessions
            WHERE user_id = ? AND revoked_at IS NULL AND expires_at > ?
            ORDER BY last_used_at DESC;
            """,
            (current_user["id"], now_iso),
        )
        rows = cur.fetchall()

    session_list = []
    for r in rows:
        session_list.append({
            "id": r["id"],
            "ip_address": r["ip_address"],
            "user_agent": r["user_agent"],
            "device_label": r["device_label"] or parse_device_label(r["user_agent"]),
            "created_at": r["created_at"],
            "last_used_at": r["last_used_at"],
            "is_current": (r["id"] == current_sess_id),
        })

    return {"sessions": session_list}


@router.delete("/sessions/{session_id}")
@router.post("/sessions/{session_id}/revoke")
async def revoke_specific_session(
    session_id: str,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Revoke a specific user session."""
    verify_csrf_token(request)
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        cur.execute(
            "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ?;",
            (now_iso, session_id.strip(), current_user["id"]),
        )
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "session_revoked", request, {"session_id": session_id})
    return {"status": "success", "message": "Session revoked."}


# ── Two-Factor Authentication (TOTP) Endpoints ───────────────────────────────

@router.post("/2fa/setup")
async def setup_two_factor(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Generate TOTP secret, QR code, and single-use recovery codes."""
    verify_csrf_token(request)
    secret = generate_totp_secret()
    qr_data_url = generate_totp_qr_data_url(secret, current_user["email"])
    plain_codes, hashed_codes = generate_recovery_codes(8)
    now_iso = datetime.now(timezone.utc).isoformat()

    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            INSERT INTO two_factor_auth (id, user_id, totp_secret, recovery_codes_hash, is_enabled, created_at, updated_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                totp_secret = excluded.totp_secret,
                recovery_codes_hash = excluded.recovery_codes_hash,
                is_enabled = 0,
                updated_at = excluded.updated_at;
            """,
            (str(uuid.uuid4()), current_user["id"], secret, json.dumps(hashed_codes), now_iso, now_iso),
        )
        db._conn.commit()

    return {
        "status": "success",
        "secret": secret,
        "qr_code": qr_data_url,
        "qr_code_data_url": qr_data_url,
        "recovery_codes": plain_codes,
    }


@router.post("/2fa/verify")
async def verify_and_enable_two_factor(
    payload: Verify2FARequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Confirm TOTP code and activate 2FA for account."""
    verify_csrf_token(request)
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT totp_secret FROM two_factor_auth WHERE user_id = ?;", (current_user["id"],))
        row = cur.fetchone()

        if not row:
            raise HTTPException(status_code=400, detail={"error": "2FA setup not initiated.", "code": "2fa_not_initiated"})

        if not verify_totp_code(row["totp_secret"], payload.code):
            raise HTTPException(status_code=400, detail={"error": "Invalid verification code. Please check your authenticator app.", "code": "invalid_code"})

        plain_codes, hashed_codes = generate_recovery_codes(8)
        cur.execute(
            "UPDATE two_factor_auth SET is_enabled = 1, recovery_codes_hash = ?, updated_at = ? WHERE user_id = ?;",
            (json.dumps(hashed_codes), now_iso, current_user["id"]),
        )
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "2fa_enabled", request)
    return {
        "status": "success",
        "message": "Two-factor authentication enabled successfully.",
        "recovery_codes": plain_codes,
    }


@router.post("/2fa/disable")
async def disable_two_factor(
    payload: Disable2FARequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Disable 2FA after password confirmation."""
    verify_csrf_token(request)
    db = get_platform_db()

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT password_hash FROM users WHERE id = ?;", (current_user["id"],))
        user = cur.fetchone()

        if user and user["password_hash"]:
            if not payload.password or not verify_password(payload.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail={"error": "Invalid password confirmation.", "code": "invalid_password"})

        cur.execute("DELETE FROM two_factor_auth WHERE user_id = ?;", (current_user["id"],))
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "2fa_disabled", request)
    return {"status": "success", "message": "Two-factor authentication has been disabled."}


# ── Profile, Data Export & Account Deletion ──────────────────────────────────

@router.get("/me")
async def get_current_user_profile(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Return current authenticated user profile and security posture."""
    db = get_platform_db()
    user_id = current_user["id"]
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, email, username, avatar_data, role_title, bio, theme_preference,
                   organization, timezone, language_preference, preferences_json,
                   password_hash, full_name, is_verified, role, created_at, updated_at
            FROM users WHERE id = ?;
            """,
            (user_id,),
        )
        user_row = dict(cur.fetchone() or {})

        cur.execute("SELECT is_enabled FROM two_factor_auth WHERE user_id = ?;", (user_id,))
        tfa = cur.fetchone()
        totp_enabled = bool(tfa and tfa["is_enabled"])

        cur.execute("SELECT provider, created_at FROM oauth_accounts WHERE user_id = ?;", (user_id,))
        oauths = cur.fetchall()

        # Active sessions count
        now_iso = datetime.now(timezone.utc).isoformat()
        cur.execute(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ? AND expires_at > ? AND revoked_at IS NULL;",
            (user_id, now_iso),
        )
        active_sessions_count = cur.fetchone()[0]

        # Last login at (from most recent session created_at)
        cur.execute(
            "SELECT created_at FROM sessions WHERE user_id = ? ORDER BY created_at DESC LIMIT 1;",
            (user_id,),
        )
        last_login_row = cur.fetchone()
        last_login_at = last_login_row[0] if last_login_row else user_row.get("created_at")

        # API keys count
        cur.execute(
            "SELECT COUNT(*) FROM api_keys WHERE user_id = ? AND is_active = 1;",
            (user_id,),
        )
        api_keys_count = cur.fetchone()[0]

        # Recent threat blocks count (high or critical blocks from api_key_usage)
        cur.execute(
            """
            SELECT COUNT(*) FROM api_key_usage u
            JOIN api_keys k ON u.api_key_id = k.id
            WHERE k.user_id = ? AND u.action_taken IN ('BLOCK', 'BLOCKED', 'auto_blocked');
            """,
            (user_id,),
        )
        recent_blocks_count = cur.fetchone()[0]

    user_prefs_dict = {}
    try:
        user_prefs_dict = json.loads(user_row.get("preferences_json") or "{}")
    except Exception:
        user_prefs_dict = {}
    has_pwd = bool(user_row.get("password_hash")) and user_prefs_dict.get("has_set_password", True)

    avatar_preset = None
    if user_row.get("preferences_json"):
        try:
            pj = json.loads(user_row["preferences_json"])
            if isinstance(pj, dict):
                avatar_preset = pj.get("avatar_preset")
        except Exception:
            pass

    profile_user = {
        "id": user_row.get("id", user_id),
        "email": user_row.get("email", current_user.get("email")),
        "username": user_row.get("username") or "",
        "full_name": user_row.get("full_name") or "",
        "avatar_data": user_row.get("avatar_data"),
        "avatar_preset": avatar_preset,
        "role_title": user_row.get("role_title") or "Security Analyst",
        "bio": user_row.get("bio") or "",
        "theme_preference": user_row.get("theme_preference") or "dark",
        "organization": user_row.get("organization") or "",
        "timezone": user_row.get("timezone") or "Asia/Dhaka",
        "language_preference": user_row.get("language_preference") or "en",
        "preferences_json": user_row.get("preferences_json") or "{}",
        "has_password": bool(has_pwd),
        "is_verified": bool(user_row.get("is_verified")),
        "email_verified": bool(user_row.get("is_verified")),
        "role": user_row.get("role", "user"),
        "totp_enabled": totp_enabled,
        "created_at": user_row.get("created_at"),
        "last_login_at": last_login_at,
        "active_sessions_count": active_sessions_count,
        "api_keys_count": api_keys_count,
        "recent_blocks_count": recent_blocks_count,
    }

    return {
        "status": "success",
        # Direct profile fields
        "id": profile_user["id"],
        "full_name": profile_user["full_name"],
        "username": profile_user["username"],
        "email": profile_user["email"],
        "email_verified": profile_user["email_verified"],
        "avatar_data": profile_user["avatar_data"],
        "avatar_preset": avatar_preset,
        "role_title": profile_user["role_title"],
        "bio": profile_user["bio"],
        "theme_preference": profile_user["theme_preference"],
        "organization": profile_user["organization"],
        "timezone": profile_user["timezone"],
        "language_preference": profile_user["language_preference"],
        "preferences_json": profile_user["preferences_json"],
        "has_password": profile_user["has_password"],
        "totp_enabled": totp_enabled,
        "created_at": profile_user["created_at"],
        "last_login_at": profile_user["last_login_at"],
        "active_sessions_count": active_sessions_count,
        "api_keys_count": api_keys_count,
        "recent_blocks_count": recent_blocks_count,
        # Backwards compatibility fields
        "user": profile_user,
        "two_factor_enabled": totp_enabled,
        "connected_accounts": [{"provider": o["provider"], "connected_at": o["created_at"]} for o in oauths],
    }


@router.patch("/me")
async def update_user_profile(
    payload: UpdateProfileRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Update profile information (full_name, username, role_title, bio, theme_preference)."""
    verify_csrf_token(request)

    user_id = current_user["id"]
    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()

    updates: list[str] = []
    params: list[Any] = []

    with db._lock:
        cur = db._cursor()

        if payload.username is not None:
            clean_username = payload.username.strip()
            # Check uniqueness against other users
            cur.execute(
                "SELECT id FROM users WHERE username = ? COLLATE NOCASE AND id != ?;",
                (clean_username, user_id),
            )
            if cur.fetchone():
                raise HTTPException(status_code=409, detail="Username is already taken.")
            updates.append("username = ?")
            params.append(clean_username)

        if payload.full_name is not None:
            updates.append("full_name = ?")
            params.append(payload.full_name.strip()[:100])

        if payload.role_title is not None:
            updates.append("role_title = ?")
            params.append(payload.role_title.strip()[:60])

        if payload.bio is not None:
            updates.append("bio = ?")
            params.append(payload.bio.strip()[:240])

        if payload.theme_preference is not None:
            updates.append("theme_preference = ?")
            params.append(payload.theme_preference.strip().lower())

        if payload.organization is not None:
            updates.append("organization = ?")
            params.append(payload.organization.strip()[:100])

        if payload.timezone is not None:
            updates.append("timezone = ?")
            params.append(payload.timezone.strip()[:60])

        if payload.language_preference is not None:
            updates.append("language_preference = ?")
            params.append(payload.language_preference.strip().lower()[:10])

        if payload.preferences_json is not None:
            p_val = payload.preferences_json
            if isinstance(p_val, (dict, list)):
                p_str = json.dumps(p_val)
            else:
                p_str = str(p_val)
            updates.append("preferences_json = ?")
            params.append(p_str)

        if updates:
            updates.append("updated_at = ?")
            params.append(now_iso)
            params.append(user_id)
            sql = f"UPDATE users SET {', '.join(updates)} WHERE id = ?;"
            cur.execute(sql, tuple(params))
            db._conn.commit()

    record_auth_audit_event(user_id, "profile_updated", request)
    return await get_current_user_profile(current_user=current_user)


@router.post("/me/avatar")
async def upload_user_avatar(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Upload and set avatar for authenticated user. Validates PNG, JPEG, WebP magic bytes (strictly rejects SVG/HTML/scripts)."""
    verify_csrf_token(request)

    raw_bytes: bytes = b""
    content_type = request.headers.get("content-type", "")

    if "application/json" in content_type:
        body = await request.json()
        avatar_str = (
            body.get("image_data")
            or body.get("avatar_data")
            or body.get("avatar")
            or body.get("file")
            or ""
        )
        if not avatar_str:
            raise HTTPException(status_code=400, detail="image_data payload is required.")
        if "," in avatar_str:
            avatar_str = avatar_str.split(",", 1)[1]
        try:
            raw_bytes = base64.b64decode(avatar_str)
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid base64 avatar data.")
    elif "multipart/form-data" in content_type:
        raw_bytes = None
        has_multipart = False
        try:
            import multipart  # noqa: F401
            has_multipart = True
        except ImportError:
            has_multipart = False

        if has_multipart:
            try:
                form = await request.form()
                file_obj = form.get("avatar") or form.get("file")
                if file_obj and hasattr(file_obj, "read"):
                    raw_bytes = await file_obj.read()
            except Exception:
                raw_bytes = None

        if not raw_bytes:
            body = await request.body()
            boundary = None
            for part in content_type.split(";"):
                if "boundary=" in part:
                    boundary = part.split("boundary=")[1].strip().strip('"').strip("'").encode("latin1")
                    break
            if boundary:
                delimiter = b"--" + boundary
                chunks = body.split(delimiter)
                for chunk in chunks:
                    if b'name="file"' in chunk or b'name="avatar"' in chunk:
                        if b"\r\n\r\n" in chunk:
                            raw_bytes = chunk.split(b"\r\n\r\n", 1)[1].rstrip(b"\r\n--")
                            break
                        elif b"\n\n" in chunk:
                            raw_bytes = chunk.split(b"\n\n", 1)[1].rstrip(b"\n--")
                            break
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="No avatar image file provided.")
    else:
        raw_bytes = await request.body()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="No avatar data received.")

    if len(raw_bytes) > MAX_AVATAR_BYTES:
        raise HTTPException(
            status_code=400,
            detail=f"Avatar file size ({len(raw_bytes)} bytes) exceeds the maximum allowed limit of 10 MB.",
        )

    mime = validate_avatar_bytes(raw_bytes)
    out_mime, opt_bytes = optimize_avatar_image(raw_bytes, mime)
    b64_str = base64.b64encode(opt_bytes).decode("ascii")
    avatar_data_uri = f"data:{out_mime};base64,{b64_str}"

    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    now_v = int(datetime.now(timezone.utc).timestamp())
    with db._lock:
        cur = db._cursor()
        cur.execute(
            "UPDATE users SET avatar_data = ?, updated_at = ? WHERE id = ?;",
            (avatar_data_uri, now_iso, current_user["id"]),
        )
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "avatar_updated", request)
    return {
        "status": "success",
        "avatar_data": avatar_data_uri,
        "avatar_url": f"/api/auth/me/avatar?v={now_v}",
        "message": "Avatar updated successfully.",
    }


@router.post("/me/avatar/preset")
async def set_avatar_preset(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Persist a color preset choice for user avatar fallback initials."""
    verify_csrf_token(request)
    body = await request.json()
    preset = str(body.get("preset", "")).strip().lower()
    valid_presets = {"cyan", "indigo", "emerald", "amber"}
    if preset not in valid_presets:
        raise HTTPException(status_code=400, detail=f"Invalid preset. Choose from: {sorted(valid_presets)}")

    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT preferences_json FROM users WHERE id = ?;", (current_user["id"],))
        row = cur.fetchone()
        prefs = {}
        if row and row["preferences_json"]:
            try:
                prefs = json.loads(row["preferences_json"])
            except Exception:
                prefs = {}
        prefs["avatar_preset"] = preset
        cur.execute(
            "UPDATE users SET preferences_json = ?, updated_at = ? WHERE id = ?;",
            (json.dumps(prefs), now_iso, current_user["id"]),
        )
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "avatar_preset_updated", request)
    return {
        "status": "success",
        "preset": preset,
        "avatar_preset": preset,
        "message": f"Avatar color preset set to {preset}.",
    }


@router.get("/me/avatar")
async def get_my_avatar(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> Response:
    """Return raw binary avatar image for authenticated user with no-store cache."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT avatar_data FROM users WHERE id = ?;", (current_user["id"],))
        row = cur.fetchone()

    if not row or not row["avatar_data"]:
        raise HTTPException(status_code=404, detail="No avatar set.")

    data_uri = row["avatar_data"]
    mime = "image/webp"
    if "," in data_uri:
        header, b64_content = data_uri.split(",", 1)
        if ";" in header:
            mime = header.split(";", 1)[0].replace("data:", "")
        img_bytes = base64.b64decode(b64_content)
    else:
        img_bytes = base64.b64decode(data_uri)

    return Response(
        content=img_bytes,
        media_type=mime,
        headers={"Cache-Control": "no-store, must-revalidate", "X-Content-Type-Options": "nosniff"},
    )


@router.get("/avatar/{user_id}")
async def get_avatar_by_user_id(
    user_id: str,
    request: Request,
) -> Response:
    """Return raw binary avatar image for a user ID."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT avatar_data FROM users WHERE id = ?;", (user_id,))
        row = cur.fetchone()

    if not row or not row["avatar_data"]:
        raise HTTPException(status_code=404, detail="Avatar not found.")

    data_uri = row["avatar_data"]
    mime = "image/webp"
    if "," in data_uri:
        header, b64_content = data_uri.split(",", 1)
        if ";" in header:
            mime = header.split(";", 1)[0].replace("data:", "")
        img_bytes = base64.b64decode(b64_content)
    else:
        img_bytes = base64.b64decode(data_uri)

    return Response(
        content=img_bytes,
        media_type=mime,
        headers={"Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"},
    )


@router.get("/me/activity")
async def get_user_activity_log(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Return user's last 20 account security activity events."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, event, ip_address, user_agent, details, timestamp
            FROM auth_audit_log
            WHERE user_id = ?
            ORDER BY timestamp DESC
            LIMIT 20;
            """,
            (current_user["id"],),
        )
        rows = cur.fetchall()

    events = []
    for r in rows:
        d = {}
        try:
            d = json.loads(r["details"]) if r["details"] else {}
        except Exception:
            pass
        events.append({
            "id": r["id"],
            "event": r["event"],
            "ip_address": r["ip_address"],
            "user_agent": r["user_agent"],
            "details": d,
            "timestamp": r["timestamp"],
        })

    return {"status": "success", "activity": events, "events": events}


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Change or set account password. Adapts to Set Password for OAuth users without requiring current password."""
    verify_csrf_token(request)
    db = get_platform_db()
    user_id = current_user["id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    valid_pwd, pwd_error = validate_password_strength(payload.new_password)
    if not valid_pwd:
        raise HTTPException(status_code=400, detail={"error": pwd_error, "code": "weak_password"})

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT password_hash, preferences_json FROM users WHERE id = ?;", (user_id,))
        user_row = cur.fetchone()
        if not user_row:
            raise HTTPException(status_code=404, detail="User not found.")

        existing_hash = user_row["password_hash"]
        user_prefs = {}
        try:
            user_prefs = json.loads(user_row["preferences_json"] or "{}")
        except Exception:
            user_prefs = {}

        has_set_pwd = user_prefs.get("has_set_password", True) if existing_hash else False

        if existing_hash and has_set_pwd:
            if not payload.current_password or not verify_password(payload.current_password, existing_hash):
                raise HTTPException(
                    status_code=400,
                    detail={"error": "Current password is incorrect.", "code": "invalid_current_password"},
                )

        new_hash = hash_password(payload.new_password)
        user_prefs["has_set_password"] = True
        new_prefs_json = json.dumps(user_prefs)
        cur.execute(
            "UPDATE users SET password_hash = ?, preferences_json = ?, failed_login_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?;",
            (new_hash, new_prefs_json, now_iso, user_id),
        )
        db._conn.commit()

    record_auth_audit_event(user_id, "password_changed", request)
    return {"status": "success", "message": "Password updated successfully."}


@router.get("/export-security-log")
async def export_security_log(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> Response:
    """Export security audit trail log as JSON attachment."""
    db = get_platform_db()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            """
            SELECT id, event, ip_address, user_agent, details, timestamp
            FROM auth_audit_log
            WHERE user_id = ?
            ORDER BY timestamp DESC;
            """,
            (current_user["id"],),
        )
        rows = []
        for r in cur.fetchall():
            d = {}
            try:
                d = json.loads(r["details"]) if r["details"] else {}
            except Exception:
                pass
            rows.append({
                "id": r["id"],
                "event": r["event"],
                "ip_address": r["ip_address"],
                "user_agent": r["user_agent"],
                "details": d,
                "timestamp": r["timestamp"],
            })

    content = json.dumps({"user_id": current_user["id"], "email": current_user["email"], "events": rows, "security_audit_events": rows}, indent=2)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="security_log_{current_user["id"][:8]}.json"'},
    )


@router.delete("/me/avatar")
async def delete_user_avatar(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Delete custom avatar and revert to initials fallback."""
    verify_csrf_token(request)

    db = get_platform_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    with db._lock:
        cur = db._cursor()
        cur.execute(
            "UPDATE users SET avatar_data = NULL, updated_at = ? WHERE id = ?;",
            (now_iso, current_user["id"]),
        )
        db._conn.commit()

    record_auth_audit_event(current_user["id"], "avatar_removed", request)
    return {
        "status": "success",
        "avatar_data": None,
        "message": "Avatar removed successfully.",
    }


@router.get("/export-data")
async def export_personal_data(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Export all personal data for GDPR compliance."""
    db = get_platform_db()
    user_id = current_user["id"]

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT id, email, full_name, is_verified, role, created_at, updated_at FROM users WHERE id = ?;", (user_id,))
        user_row = dict(cur.fetchone() or {})

        cur.execute("SELECT provider, email, created_at FROM oauth_accounts WHERE user_id = ?;", (user_id,))
        oauth_rows = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT id, ip_address, user_agent, device_label, created_at, last_used_at FROM sessions WHERE user_id = ?;", (user_id,))
        session_rows = [dict(r) for r in cur.fetchall()]

        cur.execute("SELECT event, ip_address, user_agent, timestamp, details FROM auth_audit_log WHERE user_id = ? ORDER BY timestamp DESC;", (user_id,))
        audit_rows = [dict(r) for r in cur.fetchall()]

    return {
        "export_date": datetime.now(timezone.utc).isoformat(),
        "user_profile": user_row,
        "connected_accounts": oauth_rows,
        "session_history": session_rows,
        "audit_log": audit_rows,
    }


@router.delete("/account")
async def delete_user_account(
    payload: DeleteAccountRequest,
    request: Request,
    response: Response,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Permanently delete user account, connected profiles, and active sessions."""
    verify_csrf_token(request)
    db = get_platform_db()
    user_id = current_user["id"]

    with db._lock:
        cur = db._cursor()
        cur.execute("SELECT password_hash FROM users WHERE id = ?;", (user_id,))
        user = cur.fetchone()

        if user and user["password_hash"]:
            if not payload.password or not verify_password(payload.password, user["password_hash"]):
                raise HTTPException(status_code=401, detail={"error": "Invalid password confirmation.", "code": "invalid_password"})

        # Foreign keys ON ensures cascades to oauth_accounts, sessions, tokens, 2fa
        cur.execute("DELETE FROM users WHERE id = ?;", (user_id,))
        db._conn.commit()

    record_auth_audit_event(user_id, "account_deleted", request)
    clear_auth_cookies(response)
    return {"status": "success", "message": "Account permanently deleted."}
