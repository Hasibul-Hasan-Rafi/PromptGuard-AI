"""Security, cryptography, password hashing, and token utilities for PromptGuard-AI Auth.

Phase 2 implementation:
- Argon2id password hashing with constant-time verification.
- Strong password complexity and breached-password dictionary validation.
- Short-lived signed JWT access tokens with session binding.
- Cryptographically secure refresh tokens with SHA-256 hashing.
- TOTP 2FA generation, verification, and recovery code handling.
- Fake password verification timing defense against user enumeration.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import string
from typing import Any

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
import jwt
import pyotp
import qrcode

logger = logging.getLogger("promptguard.auth.security")

# Initialize Argon2id with OWASP-recommended parameters
# m=65536 (64 MiB), t=3 iterations, p=4 parallelism
_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
)

# Common/breached passwords dictionary for local evaluation
COMMON_BREACHED_PASSWORDS = frozenset({
    "password", "password123", "password123!", "admin1234!", "1234567890",
    "promptguard", "promptguard123", "promptguard123!", "welcome123!",
    "qwerty12345", "letmein123!", "changeme123!", "iloveyou123!",
    "trustnoone1!", "dragon12345!", "monkey12345!", "master12345!",
    "sunshine123!", "princess123!", "football123!", "shadow12345!",
})

# Pre-computed dummy hash for timing-equalized login attempts when user is not found
_DUMMY_PASSWORD_HASH = _PASSWORD_HASHER.hash("promptguard_dummy_timing_salt_987654321")

# Ephemeral secret for local dev when PROMPTGUARD_JWT_SECRET is unset
_DEV_JWT_SECRET: str | None = None


def get_jwt_secret() -> str:
    """Retrieve JWT signing secret from environment, or generate ephemeral secret in dev mode."""
    global _DEV_JWT_SECRET
    env_secret = os.environ.get("PROMPTGUARD_JWT_SECRET", "").strip()
    if env_secret:
        return env_secret

    env_mode = os.environ.get("PROMPTGUARD_ENV", "development").lower().strip()
    if env_mode == "production":
        raise RuntimeError("FATAL: PROMPTGUARD_JWT_SECRET environment variable must be set in production mode.")

    if _DEV_JWT_SECRET is None:
        _DEV_JWT_SECRET = secrets.token_hex(32)
        logger.warning(
            "NOTICE: PROMPTGUARD_JWT_SECRET is unset. Generated an ephemeral in-memory signing secret for local dev."
        )
    return _DEV_JWT_SECRET


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(password: str, hashed: str | None) -> bool:
    """Verify password against Argon2id hash with constant-time equalized fallback."""
    if not hashed:
        # Perform dummy verification to equalize timing and prevent user enumeration
        try:
            _PASSWORD_HASHER.verify(_DUMMY_PASSWORD_HASH, password)
        except Exception:
            pass
        return False

    try:
        return _PASSWORD_HASHER.verify(hashed, password)
    except (VerifyMismatchError, VerificationError):
        return False
    except Exception:
        return False


def validate_password_strength(password: str) -> tuple[bool, str | None]:
    """Validate password against complexity policy and breached dictionary.

    Requirements:
    - Minimum 10 characters.
    - At least one uppercase letter.
    - At least one lowercase letter.
    - At least one digit.
    - At least one symbol.
    - Not in breached / common passwords list.
    """
    cleaned_lower = password.lower().strip()
    if cleaned_lower in COMMON_BREACHED_PASSWORDS:
        return False, "This password is too common or appears in known breach lists. Please choose a stronger password."

    if len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if len(password) > 128:
        return False, "Password cannot exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"[0-9]", password):
        return False, "Password must contain at least one number."
    if not re.search(r"""[!@#$%^&*()_+\-=\[\]{}|;':",.<>?/`~]""", password):
        return False, "Password must contain at least one special character or symbol."

    return True, None


def hash_token(token: str) -> str:
    """Return SHA-256 hash of a raw token for safe database persistence."""
    return hashlib.sha256(token.strip().encode("utf-8")).hexdigest()


def generate_secure_token(nbytes: int = 32) -> str:
    """Generate a high-entropy URL-safe token."""
    return secrets.token_urlsafe(nbytes)


def create_access_token(
    user_id: str,
    email: str,
    role: str = "user",
    session_id: str | None = None,
    expires_minutes: int = 15,
) -> str:
    """Create a short-lived signed JWT access token."""
    secret = get_jwt_secret()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=expires_minutes)

    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "session_id": session_id,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "type": "access",
    }
    return jwt.encode(payload, secret, algorithm="HS256")


def decode_access_token(token: str) -> dict[str, Any] | None:
    """Decode and validate a signed JWT access token."""
    secret = get_jwt_secret()
    try:
        payload = jwt.decode(token, secret, algorithms=["HS256"])
        if payload.get("type") != "access":
            return None
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


# ── TOTP 2FA Functions ───────────────────────────────────────────────────────

def generate_totp_secret() -> str:
    """Generate RFC 6238 compatible base32 secret."""
    return pyotp.random_base32()


def get_totp_provisioning_uri(secret: str, email: str) -> str:
    """Generate otpauth:// URI for authenticator apps."""
    totp = pyotp.TOTP(secret)
    return totp.provisioning_uri(name=email, issuer_name="PromptGuard-AI")


def generate_totp_qr_data_url(secret: str, email: str) -> str:
    """Generate base64-encoded PNG data URL for TOTP QR Code setup."""
    import base64
    uri = get_totp_provisioning_uri(secret, email)
    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    b64 = base64.b64encode(buf.getvalue()).decode("utf-8")
    return f"data:image/png;base64,{b64}"


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with standard drift window (1 step = ±30s)."""
    if not code or not re.fullmatch(r"[0-9]{6}", code.strip()):
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code.strip(), valid_window=1))


def generate_recovery_codes(count: int = 10) -> tuple[list[str], list[str]]:
    """Generate single-use recovery codes and return (plaintext_codes, hashed_codes)."""
    plain_codes = []
    hashed_codes = []
    for _ in range(count):
        part1 = "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(4))
        part2 = "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(4))
        code = f"{part1}-{part2}"
        plain_codes.append(code)
        hashed_codes.append(hash_token(code))
    return plain_codes, hashed_codes


def parse_device_label(user_agent: str | None) -> str:
    """Produce human-readable device/browser label from User-Agent string."""
    if not user_agent:
        return "Unknown Device"
    ua = user_agent.lower()

    browser = "Browser"
    if "edg/" in ua or "edge" in ua:
        browser = "Edge"
    elif "chrome/" in ua and "chromium" not in ua and "edg" not in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome" not in ua:
        browser = "Safari"
    elif "curl" in ua or "python" in ua or "httpx" in ua:
        browser = "API Client"

    os_label = "Device"
    if "windows" in ua:
        os_label = "Windows"
    elif "macintosh" in ua or "mac os" in ua:
        os_label = "macOS"
    elif "iphone" in ua or "ipad" in ua:
        os_label = "iOS"
    elif "android" in ua:
        os_label = "Android"
    elif "linux" in ua:
        os_label = "Linux"

    return f"{browser} on {os_label}"
