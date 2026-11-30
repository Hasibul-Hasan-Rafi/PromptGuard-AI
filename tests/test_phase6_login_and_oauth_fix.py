"""Comprehensive automated tests for Login Flexibility, Account Persistence, Dev Verification & Google OAuth 405 Fix.

Phase 6 Master Lock:
- Login via email, username, and @username
- Dev verify local endpoint
- Google OAuth 302 redirect handling (zero 405 Method Not Allowed)
- Dynamic callback URL calculation
- Dotenv auto-loading
- Clean error structures that prevent [object Object]
"""

from __future__ import annotations

import os
from pathlib import Path
import unittest
from unittest.mock import patch

from starlette.testclient import TestClient

from backend.auth.db import get_platform_db
from backend.auth.oauth import get_oauth_service
from backend.config import load_dotenv_if_present
from backend.fastapi_app import create_fastapi_app


class TestLoginAndOAuthFix(unittest.TestCase):
    """Test suite verifying login flexibility, account persistence, and OAuth routing."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app, base_url="http://127.0.0.1:8001")

    @classmethod
    def tearDownClass(cls) -> None:
        from backend.developer.webhooks import get_webhook_queue
        get_webhook_queue().stop_worker()
        # Clean up test accounts
        db = get_platform_db()
        with db._lock:
            cur = db._cursor()
            cur.execute("DELETE FROM users WHERE email LIKE '%@pgtest.internal';")
            db._conn.commit()

    def test_login_flexibility_email_username_and_handle(self) -> None:
        """Verify user can log in with email, username, or @handle seamlessly."""
        email = "pg_flex_analyst@pgtest.internal"
        username = "pg_flex_analyst"
        password = "MasterPassword123!"

        # 1. Register user
        reg_resp = self.client.post(
            "/api/auth/register",
            json={
                "full_name": "Flex Analyst",
                "username": username,
                "email": email,
                "password": password,
            },
        )
        self.assertIn(reg_resp.status_code, (200, 201))

        # 2. Activate via dev verify local
        verify_resp = self.client.post(
            "/api/auth/dev/verify-local",
            json={"identifier": username},
        )
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.json().get("is_verified"))

        # 3. Log in with full email
        login_email = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        self.assertEqual(login_email.status_code, 200)
        self.assertEqual(login_email.json()["status"], "success")
        self.assertEqual(login_email.json()["user"]["username"], username)

        # 4. Log in with plain username
        login_user = self.client.post(
            "/api/auth/login",
            json={"email": username, "password": password},
        )
        self.assertEqual(login_user.status_code, 200)
        self.assertEqual(login_user.json()["status"], "success")

        # 5. Log in with @username handle
        login_handle = self.client.post(
            "/api/auth/login",
            json={"email": f"@{username}", "password": password},
        )
        self.assertEqual(login_handle.status_code, 200)
        self.assertEqual(login_handle.json()["status"], "success")

        # 6. Log in using 'identifier' field instead of 'email'
        login_ident = self.client.post(
            "/api/auth/login",
            json={"identifier": f"@{username}", "password": password},
        )
        self.assertEqual(login_ident.status_code, 200)
        self.assertEqual(login_ident.json()["status"], "success")

        # 7. Wrong password returns structured 401
        wrong_pwd = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": "WrongPassword123!"},
        )
        self.assertEqual(wrong_pwd.status_code, 401)
        err_detail = wrong_pwd.json().get("detail")
        self.assertIsInstance(err_detail, dict)
        self.assertEqual(err_detail.get("code"), "invalid_credentials")

    def test_dev_verify_local_flow(self) -> None:
        """Verify dev verify endpoint activates unverified accounts cleanly."""
        email = "pg_unverified@pgtest.internal"
        username = "pg_unverified_dev"
        password = "SecurePassword123!"

        # Register unverified user
        self.client.post(
            "/api/auth/register",
            json={
                "full_name": "Unverified Tester",
                "username": username,
                "email": email,
                "password": password,
            },
        )

        # Verify using loopback dev verify
        res = self.client.post(
            "/api/auth/dev/verify-local",
            json={"email": email},
        )
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data.get("status"), "success")
        self.assertTrue(data.get("is_verified"))

        # Check DB state
        db = get_platform_db()
        with db._lock:
            cur = db._cursor()
            cur.execute("SELECT is_verified FROM users WHERE email = ?;", (email,))
            row = cur.fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row["is_verified"], 1)

    def test_google_oauth_routes_and_zero_405(self) -> None:
        """Verify GET /api/auth/oauth/google returns 302 and never 405 Method Not Allowed."""
        # Test status endpoint
        status_resp = self.client.get("/api/auth/oauth/status")
        self.assertEqual(status_resp.status_code, 200)
        data = status_resp.json()
        self.assertIn("callback_url", data)
        self.assertIn("/api/auth/google/callback", data["callback_url"])

        alias_status = self.client.get("/api/auth/google/status")
        self.assertEqual(alias_status.status_code, 200)

        # Test GET /api/auth/oauth/google when unconfigured -> redirects to /auth/login?oauth=google_unconfigured
        # We set follow_redirects=False to verify the 302 response directly
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "", "GOOGLE_CLIENT_SECRET": ""}):
            get_oauth_service(reload=True)
            resp = self.client.get("/api/auth/oauth/google", follow_redirects=False)
            self.assertEqual(resp.status_code, 302)
            self.assertIn("oauth=google_unconfigured", resp.headers["location"])

            # Test GET /api/auth/google alias -> also 302
            alias_resp = self.client.get("/api/auth/google", follow_redirects=False)
            self.assertEqual(alias_resp.status_code, 302)
            self.assertIn("oauth=google_unconfigured", alias_resp.headers["location"])

        # Mock configured Google OAuth credentials
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "mock_id.apps.googleusercontent.com", "GOOGLE_CLIENT_SECRET": "mock_secret"}):
            get_oauth_service(reload=True)
            cfg_status = self.client.get("/api/auth/oauth/status")
            self.assertTrue(cfg_status.json().get("google_configured"))

            # When configured, GET /api/auth/oauth/google must 302 redirect to accounts.google.com
            configured_resp = self.client.get("/api/auth/oauth/google", follow_redirects=False)
            self.assertEqual(configured_resp.status_code, 302)
            self.assertIn("accounts.google.com", configured_resp.headers["location"])
            self.assertIn("client_id=mock_id", configured_resp.headers["location"])

            # Reset service singleton
            get_oauth_service(reload=True)

    def test_error_response_formatting_no_object_object(self) -> None:
        """Verify API error payloads provide structured text rather than causing [object Object]."""
        # Test 422 Unprocessable Entity (missing password)
        resp_422 = self.client.post("/api/auth/login", json={"email": "nobody@test.com"})
        self.assertEqual(resp_422.status_code, 422)
        d_422 = resp_422.json().get("detail")
        self.assertIsInstance(d_422, list)
        self.assertTrue(any("password" in str(err) for err in d_422))

        # Test 400 Bad Request (weak password)
        resp_400 = self.client.post(
            "/api/auth/register",
            json={"email": "weak@pgtest.internal", "password": "weak"},
        )
        self.assertEqual(resp_400.status_code, 400)
        d_400 = resp_400.json().get("detail")
        self.assertIsInstance(d_400, dict)
        self.assertIn("error", d_400)

    def test_dotenv_parser(self) -> None:
        """Verify .env parser accurately extracts key-value pairs without overriding existing env."""
        import tempfile
        with tempfile.NamedTemporaryFile("w+", suffix=".env", delete=False) as f:
            f.write("# Sample configuration\n")
            f.write("TEST_PARSER_VAR=hello_world\n")
            f.write("export TEST_PARSER_QUOTED=\"spaced value\"\n")
            temp_path = Path(f.name)

        try:
            loaded = load_dotenv_if_present(temp_path)
            self.assertTrue(loaded)
            self.assertEqual(os.environ.get("TEST_PARSER_VAR"), "hello_world")
            self.assertEqual(os.environ.get("TEST_PARSER_QUOTED"), "spaced value")
        finally:
            if temp_path.exists():
                temp_path.unlink()
            os.environ.pop("TEST_PARSER_VAR", None)
            os.environ.pop("TEST_PARSER_QUOTED", None)


if __name__ == "__main__":
    unittest.main()
