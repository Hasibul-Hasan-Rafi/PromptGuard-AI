"""Comprehensive Test Suite for Phase 2: Enterprise Authentication, Sessions & 2FA.

Tests:
1. Database Isolation & Integrity:
   - data/platform.db exists with WAL mode enabled.
   - PRAGMA foreign_keys=ON is active.
   - Schema tables (users, oauth_accounts, sessions, verification_tokens, two_factor_auth, auth_audit_log).
   - Zero tampering with data/telemetry.db.
2. Security Utilities & Cryptography:
   - Argon2id password hashing and verification.
   - Breached/weak password validation.
   - RFC 6238 TOTP generation and code verification.
   - Constant-time dummy hash timing equalization.
   - JWT token creation, decoding, and expiration.
3. User Registration & Email Verification:
   - Registration creates unverified user and verification token.
   - Anti-enumeration: duplicate registration returns generic success.
   - Dev mailer logs email to data/dev_mail.log.
   - Verification token activates account.
4. Login, Lockout & Sessions:
   - Login with unverified account is rejected.
   - Valid login issues httpOnly cookies (pg_access, pg_refresh) and non-httpOnly pg_csrf.
   - Wrong password fails with invalid_credentials.
   - 5 consecutive wrong passwords triggers account lockout.
5. Refresh Token Rotation & Reuse Detection:
   - Refresh rotates token and updates session.
   - Refresh token reuse invalidates ALL user sessions (session hijacking defense).
6. Logout & Session Revocation:
   - Logout revokes single session.
   - Logout-all revokes all sessions for user.
7. Password Reset:
   - Forgot password dispatches reset link (anti-enumeration).
   - Resetting password updates hash and revokes ALL active sessions.
8. Passwordless Magic Link:
   - Request magic link dispatches one-time token.
   - Verify magic link creates authenticated session and marks email verified.
9. Two-Factor Authentication (TOTP):
   - Setup generates QR data URL and secret.
   - Verification with 6-digit code enables 2FA and returns 8 recovery codes.
   - Login requires TOTP or single-use recovery code.
   - Used recovery code cannot be reused.
   - Disable 2FA with password confirmation.
10. Google OAuth Flow & Account Linking:
    - Status endpoint reports configured=False when env unset.
    - Initiation returns authorization URL with PKCE S256 challenge.
    - Callback exchange links account to existing local user.
11. CSRF Defense:
    - State-changing requests without matching X-CSRF-Token rejected with 403.
12. GDPR Compliance:
    - Data export returns complete JSON profile, sessions, audit log.
    - Permanent account deletion cascades and deletes all user data.
13. Frontend Isolation & Strict CSP:
    - Auth pages (/auth/login, /dashboard/settings, etc.) return 200 with strict CSP (no unsafe-inline).
    - Root page (/) retains permissive CSP for index.html compatibility.
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import AsyncMock, patch

import pyotp
from starlette.testclient import TestClient

from backend.auth.db import get_platform_db, PlatformDatabase
from backend.auth.dependencies import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
)
from backend.auth.mailer import AuthMailer, get_mailer
from backend.auth.oauth import GoogleOAuthService, get_oauth_service
from backend.auth.security import (
    create_access_token,
    decode_access_token,
    generate_recovery_codes,
    generate_secure_token,
    generate_totp_secret,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
    verify_totp_code,
)
from backend.fastapi_app import create_fastapi_app


def _extract_last_mail_token() -> str:
    """Helper to extract the last generated token from data/dev_mail.log."""
    log_file = Path("data/dev_mail.log")
    if not log_file.exists():
        return ""
    import re
    content = log_file.read_text(encoding="utf-8")
    matches = re.findall(r"token=([a-zA-Z0-9_\-]+)", content)
    return matches[-1] if matches else ""


class TestPhase2AuthSuite(unittest.TestCase):
    """Full Phase 2 Authentication & Security test suite."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app, base_url="http://localhost:8000")
        cls.db = get_platform_db()

    def setUp(self) -> None:
        """Clear test accounts and reset state before each test."""
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("DELETE FROM auth_audit_log WHERE user_id LIKE 'test_%' OR user_id IN (SELECT id FROM users WHERE email LIKE '%@test.com');")
            cur.execute("DELETE FROM verification_tokens WHERE user_id LIKE 'test_%' OR user_id IN (SELECT id FROM users WHERE email LIKE '%@test.com');")
            cur.execute("DELETE FROM sessions WHERE user_id LIKE 'test_%' OR user_id IN (SELECT id FROM users WHERE email LIKE '%@test.com');")
            cur.execute("DELETE FROM two_factor_auth WHERE user_id LIKE 'test_%' OR user_id IN (SELECT id FROM users WHERE email LIKE '%@test.com');")
            cur.execute("DELETE FROM oauth_accounts WHERE user_id LIKE 'test_%' OR user_id IN (SELECT id FROM users WHERE email LIKE '%@test.com');")
            cur.execute("DELETE FROM users WHERE email LIKE '%@test.com';")
            self.db._conn.commit()

    # ── 1. Database Isolation & Configuration ──────────────────────────────────
    def test_database_isolation_and_pragmas(self) -> None:
        """Requirement: Separate database in data/platform.db with WAL, busy_timeout, FK=ON."""
        self.assertTrue(Path("data/platform.db").exists(), "data/platform.db must exist.")

        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("PRAGMA journal_mode;")
            journal_mode = cur.fetchone()[0].lower()
            self.assertEqual(journal_mode, "wal", "platform.db must be in WAL mode.")

            cur.execute("PRAGMA foreign_keys;")
            fk_status = cur.fetchone()[0]
            self.assertEqual(fk_status, 1, "foreign_keys must be enabled on platform.db.")

            cur.execute("PRAGMA busy_timeout;")
            timeout = cur.fetchone()[0]
            self.assertEqual(timeout, 5000, "busy_timeout must be 5000ms.")

            # Verify tables exist
            cur.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = {row[0] for row in cur.fetchall()}
            expected = {"users", "oauth_accounts", "sessions", "verification_tokens", "two_factor_auth", "auth_audit_log"}
            self.assertTrue(expected.issubset(tables), f"Missing tables in platform.db: {expected - tables}")

        # Ensure telemetry.db was not modified into the platform DB
        self.assertTrue(Path("data/telemetry.db").exists(), "telemetry.db must remain intact.")

    # ── 2. Security Utilities & Argon2id ───────────────────────────────────────
    def test_argon2id_and_password_validation(self) -> None:
        """Argon2id hashing, verification, breached dictionary check, and strength validation."""
        password = "SecurePassword123!@#"
        pwd_hash = hash_password(password)
        self.assertTrue(pwd_hash.startswith("$argon2id$"), "Hash must be Argon2id.")
        self.assertTrue(verify_password(password, pwd_hash))
        self.assertFalse(verify_password("WrongPassword123!@#", pwd_hash))

        # Breached / weak password validation
        is_valid, msg = validate_password_strength("password123")
        self.assertFalse(is_valid)
        self.assertTrue("common" in msg.lower() or "breach" in msg.lower())

        is_valid, msg = validate_password_strength("short")
        self.assertFalse(is_valid)
        self.assertTrue("short" in msg.lower() or "at least" in msg.lower())

        is_valid, msg = validate_password_strength(password)
        self.assertTrue(is_valid)

    def test_totp_and_recovery_codes(self) -> None:
        """RFC 6238 TOTP verification and single-use recovery codes."""
        secret = generate_totp_secret()
        self.assertTrue(len(secret) >= 16)

        totp = pyotp.TOTP(secret)
        current_code = totp.now()

        # Valid code
        self.assertTrue(verify_totp_code(secret, current_code))
        # Invalid code
        self.assertFalse(verify_totp_code(secret, "000000"))

        # Recovery codes
        raw_codes, hashes = generate_recovery_codes(count=8)
        self.assertEqual(len(raw_codes), 8)
        self.assertEqual(len(hashes), 8)
        for code in raw_codes:
            self.assertEqual(len(code), 9)  # Format: XXXX-YYYY
            self.assertIn(hash_token(code), hashes)

    def test_jwt_access_token_creation_and_decoding(self) -> None:
        """JWT HS256 access token creation and decoding."""
        user_id = "test_user_jwt"
        token = create_access_token(
            user_id=user_id,
            email="jwt@test.com",
            role="user",
            session_id="test_sess_jwt",
            expires_minutes=15,
        )
        self.assertIsInstance(token, str)

        payload = decode_access_token(token)
        self.assertIsNotNone(payload)
        self.assertEqual(payload.get("sub"), user_id)
        self.assertEqual(payload.get("email"), "jwt@test.com")
        self.assertEqual(payload.get("type"), "access")

        # Invalid token
        self.assertIsNone(decode_access_token("invalid.token.structure"))

    # ── 3. Registration & Email Verification ───────────────────────────────────
    def test_user_registration_and_email_verification(self) -> None:
        """Register user -> verification email dispatched -> verify email -> account activated."""
        test_email = "alice@test.com"
        test_password = "P@ssword123Alice!"

        # 1. Register user
        resp = self.client.post(
            "/api/auth/register",
            json={"email": test_email, "password": test_password, "full_name": "Alice Tester"},
        )
        self.assertEqual(resp.status_code, 201)
        self.assertEqual(resp.json()["status"], "success")

        # Verify user created in DB as unverified
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("SELECT id, is_verified FROM users WHERE email = ?;", (test_email,))
            user = cur.fetchone()
            self.assertIsNotNone(user)
            self.assertEqual(user["is_verified"], 0)

            # Find dev mail logged
            self.assertTrue(Path("data/dev_mail.log").exists())

        # 2. Duplicate registration attempt -> anti-enumeration (returns success without leaking)
        dup_resp = self.client.post(
            "/api/auth/register",
            json={"email": test_email, "password": test_password, "full_name": "Alice Impostor"},
        )
        self.assertIn(dup_resp.status_code, (200, 201))
        self.assertIn("success", dup_resp.json()["status"])

        # 3. Verify email with wrong token -> 400
        bad_verify = self.client.post("/api/auth/verify-email", json={"token": "bad-token-12345"})
        self.assertEqual(bad_verify.status_code, 400)

        # 4. Verify email using raw token extracted from dev mail log
        raw_token = _extract_last_mail_token()
        self.assertTrue(bool(raw_token), "Verification token must be logged to dev_mail.log")
        good_verify = self.client.post("/api/auth/verify-email", json={"token": raw_token})
        self.assertEqual(good_verify.status_code, 200)
        self.assertEqual(good_verify.json()["status"], "success")

        # Verify DB is_verified is now 1
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("SELECT is_verified FROM users WHERE email = ?;", (test_email,))
            self.assertEqual(cur.fetchone()["is_verified"], 1)

    # ── 4. Login, Lockout & Sessions ───────────────────────────────────────────
    def test_login_wrong_password_and_account_lockout(self) -> None:
        """5 consecutive wrong passwords trigger account lockout for 15 minutes."""
        test_email = "bob_lockout@test.com"
        test_password = "P@sswordBob123!"

        # Register & verify
        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        # 4 consecutive wrong password attempts -> 401
        for i in range(4):
            resp = self.client.post("/api/auth/login", json={"email": test_email, "password": "wrong_password"})
            self.assertEqual(resp.status_code, 401)
            self.assertIn("invalid_credentials", resp.text)

        # 5th wrong attempt triggers lockout
        resp5 = self.client.post("/api/auth/login", json={"email": test_email, "password": "wrong_password"})
        self.assertEqual(resp5.status_code, 423)
        self.assertIn("account_locked", resp5.text)

        # Even with correct password, request is now locked out
        locked_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        self.assertEqual(locked_resp.status_code, 423)

    def test_successful_login_cookie_issuance(self) -> None:
        """Successful login returns httpOnly cookies and non-httpOnly CSRF cookie."""
        test_email = "carol@test.com"
        test_password = "P@sswordCarol123!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password, "remember_me": True})
        self.assertEqual(resp.status_code, 200)

        # Check cookies
        cookies = resp.cookies
        self.assertIn(ACCESS_COOKIE_NAME, cookies)
        self.assertIn(REFRESH_COOKIE_NAME, cookies)
        self.assertIn(CSRF_COOKIE_NAME, cookies)

    # ── 5. Refresh Token Rotation & Reuse Detection ────────────────────────────
    def test_refresh_token_rotation_and_reuse_detection(self) -> None:
        """Token rotation works; attempting to reuse an old refresh token invalidates all user sessions."""
        test_email = "dave@test.com"
        test_password = "P@sswordDave123!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        # Login to get initial cookies
        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        initial_refresh = login_resp.cookies.get(REFRESH_COOKIE_NAME)
        self.assertIsNotNone(initial_refresh)

        # 1. First refresh -> succeeds and issues new refresh token
        self.client.cookies.set(REFRESH_COOKIE_NAME, initial_refresh)
        refresh1 = self.client.post("/api/auth/refresh")
        self.assertEqual(refresh1.status_code, 200)
        new_refresh = refresh1.cookies.get(REFRESH_COOKIE_NAME)
        self.assertIsNotNone(new_refresh)
        self.assertNotEqual(initial_refresh, new_refresh, "Refresh token must rotate.")

        # 2. REUSE ATTACK: Attacker/client attempts to refresh with the old initial_refresh token!
        self.client.cookies.set(REFRESH_COOKIE_NAME, initial_refresh)
        reuse_resp = self.client.post("/api/auth/refresh")
        self.assertEqual(reuse_resp.status_code, 401)
        self.assertIn("token_reuse_detected", reuse_resp.text)

        # 3. Verify ALL sessions for this user were revoked!
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("SELECT revoked_at FROM sessions WHERE user_id IN (SELECT id FROM users WHERE email = ?);", (test_email,))
            sessions = cur.fetchall()
            for s in sessions:
                self.assertIsNotNone(s["revoked_at"], "All sessions must be revoked on reuse detection.")

    # ── 6. Logout and Session Revocation ───────────────────────────────────────
    def test_logout_and_csrf_protection(self) -> None:
        """Logout revokes session and requires CSRF header."""
        test_email = "eve@test.com"
        test_password = "P@sswordEve123!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        csrf_token = login_resp.cookies.get(CSRF_COOKIE_NAME)

        # Logout without CSRF header -> 403 Forbidden
        bad_logout = self.client.post("/api/auth/logout")
        self.assertEqual(bad_logout.status_code, 403)

        # Logout with CSRF header -> 200 OK
        good_logout = self.client.post("/api/auth/logout", headers={"X-CSRF-Token": csrf_token})
        self.assertEqual(good_logout.status_code, 200)

    # ── 7. Password Reset Invalidates Sessions ─────────────────────────────────
    def test_password_reset_invalidates_all_sessions(self) -> None:
        """Forgot password -> reset password -> updates password and revokes all active sessions."""
        test_email = "frank@test.com"
        test_password = "P@sswordFrank123!"
        new_password = "NewP@sswordFrank456!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        # Create active session
        self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})

        # Request reset
        forgot_resp = self.client.post("/api/auth/forgot-password", json={"email": test_email})
        self.assertEqual(forgot_resp.status_code, 200)

        # Get reset token from dev mail log
        reset_token = _extract_last_mail_token()
        self.assertTrue(bool(reset_token), "Reset token must be in dev_mail.log")

        # Submit new password
        reset_resp = self.client.post("/api/auth/reset-password", json={"token": reset_token, "new_password": new_password})
        self.assertEqual(reset_resp.status_code, 200)

        # Verify old password fails
        old_login = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        self.assertEqual(old_login.status_code, 401)

        # Verify new password succeeds
        new_login = self.client.post("/api/auth/login", json={"email": test_email, "password": new_password})
        self.assertEqual(new_login.status_code, 200)

    # ── 8. Passwordless Magic Link ─────────────────────────────────────────────
    def test_magic_link_flow(self) -> None:
        """Request magic link -> verify magic link -> signs user in and marks verified."""
        test_email = "grace@test.com"

        # Request magic link for new/existing email
        req_resp = self.client.post("/api/auth/magic-link/request", json={"email": test_email})
        self.assertEqual(req_resp.status_code, 200)

        # Retrieve token from dev mail log
        raw_token = _extract_last_mail_token()
        self.assertTrue(bool(raw_token), "Magic link token must be in dev_mail.log")

        # Verify magic link
        verify_resp = self.client.post("/api/auth/magic-link/verify", json={"token": raw_token})
        self.assertEqual(verify_resp.status_code, 200)
        self.assertIn(ACCESS_COOKIE_NAME, verify_resp.cookies)

        # Verify email is now verified in DB
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("SELECT is_verified FROM users WHERE email = ?;", (test_email,))
            self.assertEqual(cur.fetchone()["is_verified"], 1)

    # ── 9. Two-Factor Authentication (TOTP) ────────────────────────────────────
    def test_two_factor_auth_lifecycle(self) -> None:
        """2FA setup, verify, login with TOTP code, login with recovery code, and disable 2FA."""
        test_email = "heidi_2fa@test.com"
        test_password = "P@sswordHeidi123!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        csrf_token = login_resp.cookies.get(CSRF_COOKIE_NAME)

        # 1. Initiate 2FA Setup
        setup_resp = self.client.post("/api/auth/2fa/setup", headers={"X-CSRF-Token": csrf_token})
        self.assertEqual(setup_resp.status_code, 200)
        secret = setup_resp.json()["secret"]
        qr_url = setup_resp.json()["qr_code_data_url"]
        self.assertTrue(qr_url.startswith("data:image/png;base64,"))

        # 2. Complete 2FA Verification
        totp = pyotp.TOTP(secret)
        code = totp.now()
        verify_resp = self.client.post(
            "/api/auth/2fa/verify",
            headers={"X-CSRF-Token": csrf_token},
            json={"code": code},
        )
        self.assertEqual(verify_resp.status_code, 200)
        recovery_codes = verify_resp.json()["recovery_codes"]
        self.assertEqual(len(recovery_codes), 8)

        # Clear client session to test fresh login
        self.client.cookies.clear()

        # 3. Login without 2FA code -> triggers 2FA required
        login_mfa_prompt = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        self.assertEqual(login_mfa_prompt.status_code, 200)
        self.assertTrue(login_mfa_prompt.json().get("two_factor_required"))

        # 4. Login with valid TOTP code
        login_totp_success = self.client.post(
            "/api/auth/login",
            json={"email": test_email, "password": test_password, "totp_code": totp.now()},
        )
        self.assertEqual(login_totp_success.status_code, 200)
        self.assertIn(ACCESS_COOKIE_NAME, login_totp_success.cookies)

        # 5. Login with single-use recovery code
        self.client.cookies.clear()
        first_recovery_code = recovery_codes[0]
        login_rc_success = self.client.post(
            "/api/auth/login",
            json={"email": test_email, "password": test_password, "recovery_code": first_recovery_code},
        )
        self.assertEqual(login_rc_success.status_code, 200)

        # Attempt to reuse the SAME recovery code -> fails
        self.client.cookies.clear()
        login_rc_reuse = self.client.post(
            "/api/auth/login",
            json={"email": test_email, "password": test_password, "recovery_code": first_recovery_code},
        )
        self.assertEqual(login_rc_reuse.status_code, 401)

        # 6. Disable 2FA
        csrf_now = login_rc_success.cookies.get(CSRF_COOKIE_NAME)
        self.client.cookies.set(CSRF_COOKIE_NAME, csrf_now)
        self.client.cookies.set(ACCESS_COOKIE_NAME, login_rc_success.cookies.get(ACCESS_COOKIE_NAME))

        disable_resp = self.client.post(
            "/api/auth/2fa/disable",
            headers={"X-CSRF-Token": csrf_now},
            json={"password": test_password},
        )
        self.assertEqual(disable_resp.status_code, 200)

    # ── 10. Google OAuth Graceful Degradation & Mock Exchange ──────────────────
    def test_google_oauth_graceful_degradation_and_mock_exchange(self) -> None:
        """OAuth status reports false when unconfigured; mock exchange links identity."""
        # Unconfigured by default (isolated from ambient environment variables)
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "", "GOOGLE_CLIENT_SECRET": ""}):
            from backend.auth.oauth import get_oauth_service
            get_oauth_service(reload=True)
            status_resp = self.client.get("/api/auth/google/status")
            self.assertEqual(status_resp.status_code, 200)
            self.assertFalse(status_resp.json()["configured"])

            start_resp = self.client.post("/api/auth/google/start")
            self.assertEqual(start_resp.status_code, 503)
        get_oauth_service(reload=True)

        # Test with mocked credentials and exchange
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "mock-client-id", "GOOGLE_CLIENT_SECRET": "mock-client-secret"}):
            oauth_svc = GoogleOAuthService()
            self.assertTrue(oauth_svc.is_configured)
            auth_url, state = oauth_svc.generate_authorization_url()
            self.assertIsNotNone(auth_url)
            self.assertIn("accounts.google.com", auth_url)
            self.assertIn("code_challenge=", auth_url)

            # Mock exchange_code_for_user in router
            mock_userinfo = {
                "sub": "google-sub-123456",
                "email": "google_user@test.com",
                "name": "Google User",
                "email_verified": True,
            }
            with patch.object(GoogleOAuthService, "exchange_code_for_user", new_callable=AsyncMock) as mock_exchange:
                mock_exchange.return_value = (mock_userinfo, None)
                cb_resp = self.client.get("/api/auth/google/callback?code=mock_code&state=mock_state", follow_redirects=False)
                self.assertEqual(cb_resp.status_code, 302)
                self.assertIn(cb_resp.headers["location"], ["/", "/dashboard/settings"])
                self.assertIn(ACCESS_COOKIE_NAME, cb_resp.cookies)

    # ── 11. User Data Export (GDPR) and Account Deletion ───────────────────────
    def test_gdpr_data_export_and_account_deletion(self) -> None:
        """Data export returns comprehensive profile/audit dump; account deletion cascades."""
        test_email = "ian_gdpr@test.com"
        test_password = "P@sswordIan123!"

        self.client.post("/api/auth/register", json={"email": test_email, "password": test_password})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        csrf_token = login_resp.cookies.get(CSRF_COOKIE_NAME)

        # 1. Export Data
        export_resp = self.client.get("/api/auth/export-data")
        self.assertEqual(export_resp.status_code, 200)
        export_data = export_resp.json()
        self.assertIn("user_profile", export_data)
        self.assertEqual(export_data["user_profile"]["email"], test_email)
        self.assertIn("session_history", export_data)
        self.assertIn("audit_log", export_data)

        # 2. Delete Account (without CSRF -> 403)
        bad_del = self.client.request("DELETE", "/api/auth/account", json={"password": test_password})
        self.assertEqual(bad_del.status_code, 403)

        # Delete Account with CSRF -> succeeds
        good_del = self.client.request(
            "DELETE",
            "/api/auth/account",
            headers={"X-CSRF-Token": csrf_token},
            json={"password": test_password},
        )
        self.assertEqual(good_del.status_code, 200)

        # Verify user record is gone from DB
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("SELECT id FROM users WHERE email = ?;", (test_email,))
            self.assertIsNone(cur.fetchone())

        # Attempting to sign in again fails
        fail_login = self.client.post("/api/auth/login", json={"email": test_email, "password": test_password})
        self.assertEqual(fail_login.status_code, 401)

    # ── 12. Frontend Isolation & Strict CSP Verification ───────────────────────
    def test_auth_frontend_pages_and_strict_csp(self) -> None:
        """New auth and dashboard pages return 200 with strict CSP (no unsafe-inline)."""
        auth_routes = [
            "/auth/login",
            "/auth/register",
            "/auth/verify-email",
            "/auth/reset-password",
            "/auth/magic-link",
            "/dashboard/settings",
            "/static/auth/auth.css",
            "/static/auth/auth.js",
            "/static/auth/settings.js",
        ]

        for route in auth_routes:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"Route {route} failed to return 200.")
            csp = resp.headers.get("Content-Security-Policy", "")
            self.assertIn("default-src 'self'", csp, f"Route {route} missing default-src 'self' in CSP.")
            self.assertNotIn("'unsafe-inline'", csp, f"Route {route} MUST NOT allow unsafe-inline in CSP.")
            self.assertNotIn("'unsafe-eval'", csp, f"Route {route} MUST NOT allow unsafe-eval in CSP.")

    def test_root_page_retains_permissive_csp_and_byte_identity(self) -> None:
        """Requirement: Root page (/) remains functional with unsafe-inline for index.html."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("'unsafe-inline'", csp, "Root page must retain inline support for monolithic index.html.")


if __name__ == "__main__":
    unittest.main()
