"""Comprehensive Verification Tests for Phase 1 Fixes (ISS-01 to ISS-06).

Validates:
1. ISS-02 (Auth Bypass Fix):
   - Direct local access (127.0.0.1) without API key allowed by default.
   - Proxy headers (X-Forwarded-For, X-Real-IP, Forwarded) disable loopback bypass.
   - PROMPTGUARD_STRICT_AUTH=true strictly requires API key even on loopback.
   - Valid API key succeeds under all configurations.
2. ISS-03 (Security Headers):
   - GET / returns 200 with identical body to index.html on disk.
   - Required headers present: X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy.
   - Content-Security-Policy for GET / allows inline scripts/styles for monolithic page.
   - Strict Content-Security-Policy applied to API routes.
3. ISS-04 (CORS Configuration):
   - Default empty origins list does not attach CORS headers.
   - Configured origins are respected.
   - Wildcard origin disables credentials.
4. ISS-01 (Configuration Validator):
   - Malformed port values fail fast with ConfigurationError.
   - Missing optional/new-feature variables emit non-blocking warnings.
5. ISS-05 (Template Caching):
   - Template bytes are cached in memory.
"""

from __future__ import annotations

import os
from pathlib import Path
import unittest
from unittest.mock import patch

from starlette.testclient import TestClient

from backend.config import AppConfig, ConfigurationError, get_config
from backend.fastapi_app import create_fastapi_app, _get_page_content, _PAGE_PATH
from backend.security import APIKeyAuthenticator


class TestISS02AuthBypass(unittest.TestCase):
    """Test ISS-02: Authenticator loopback handling, proxy header detection, and strict auth."""

    def test_default_loopback_allowed_without_proxy_headers(self) -> None:
        """Requirement: Keep current loopback behavior by default for direct local access."""
        auth = APIKeyAuthenticator(expected_key="")
        # Direct local request from 127.0.0.1 with empty/standard headers
        is_auth, reason = auth.authenticate_request({}, client_ip="127.0.0.1")
        self.assertTrue(is_auth)
        self.assertEqual(reason, "LOCAL_DEV_LOOPBACK_ALLOWED")

    def test_remote_client_blocked_when_unconfigured(self) -> None:
        """Remote client IP is blocked when no API key is configured."""
        auth = APIKeyAuthenticator(expected_key="")
        is_auth, reason = auth.authenticate_request({}, client_ip="198.51.100.1")
        self.assertFalse(is_auth)
        self.assertEqual(reason, "AUTH_NOT_CONFIGURED_REMOTE_BLOCKED")

    def test_proxy_headers_disable_loopback_bypass(self) -> None:
        """Requirement: Ignore loopback bypass whenever proxy headers are present."""
        auth = APIKeyAuthenticator(expected_key="")
        proxy_cases = (
            {"X-Forwarded-For": "203.0.113.195"},
            {"x-forwarded-for": "10.0.0.1"},
            {"X-Real-IP": "203.0.113.50"},
            {"Forwarded": "for=192.0.2.60;proto=http;by=203.0.113.43"},
        )
        for headers in proxy_cases:
            with self.subTest(headers=headers):
                is_auth, reason = auth.authenticate_request(headers, client_ip="127.0.0.1")
                self.assertFalse(is_auth, f"Should reject loopback bypass when proxy header {headers} is present")
                self.assertEqual(reason, "AUTH_NOT_CONFIGURED_REMOTE_BLOCKED")

    def test_strict_auth_mode_disables_loopback_bypass(self) -> None:
        """Requirement: PROMPTGUARD_STRICT_AUTH=true always requires the API key."""
        with patch.dict(os.environ, {"PROMPTGUARD_STRICT_AUTH": "true"}):
            auth = APIKeyAuthenticator(expected_key="")
            is_auth, reason = auth.authenticate_request({}, client_ip="127.0.0.1")
            self.assertFalse(is_auth)
            self.assertEqual(reason, "AUTH_NOT_CONFIGURED_REMOTE_BLOCKED")

    def test_valid_api_key_authenticates_regardless_of_proxy_or_strict_mode(self) -> None:
        """Valid API key is always accepted when configured."""
        key = "test_secret_api_key_12345"
        auth = APIKeyAuthenticator(expected_key=key)

        with patch.dict(os.environ, {"PROMPTGUARD_STRICT_AUTH": "true"}):
            # 1. Bearer token
            is_auth, reason = auth.authenticate_request(
                {"Authorization": f"Bearer {key}", "X-Forwarded-For": "203.0.113.1"},
                client_ip="127.0.0.1",
            )
            self.assertTrue(is_auth)
            self.assertEqual(reason, "AUTHENTICATED")

            # 2. X-API-Key header
            is_auth, reason = auth.authenticate_request(
                {"X-API-Key": key},
                client_ip="198.51.100.2",
            )
            self.assertTrue(is_auth)
            self.assertEqual(reason, "AUTHENTICATED")

            # 3. Invalid key
            is_auth, reason = auth.authenticate_request(
                {"X-API-Key": "wrong_key"},
                client_ip="127.0.0.1",
            )
            self.assertFalse(is_auth)
            self.assertEqual(reason, "INVALID_API_KEY")


class TestISS03SecurityHeaders(unittest.TestCase):
    """Test ISS-03: Security headers and route-specific CSP."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app)

    def test_get_root_status_and_body_identical_to_template(self) -> None:
        """Requirement: GET / still returns 200 with an identical body."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        expected_bytes = _PAGE_PATH.read_bytes()
        self.assertEqual(resp.content, expected_bytes)

    def test_get_root_security_headers_and_csp(self) -> None:
        """Requirement: Baseline headers present and CSP allows inline for index.html."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)

        # Baseline security headers
        self.assertEqual(resp.headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp.headers.get("x-frame-options"), "DENY")
        self.assertEqual(resp.headers.get("referrer-policy"), "strict-origin-when-cross-origin")
        self.assertIn("camera=()", resp.headers.get("permissions-policy", ""))

        # CSP check
        csp = resp.headers.get("content-security-policy", "")
        self.assertIn("default-src 'self'", csp)
        self.assertIn("'unsafe-inline'", csp)
        self.assertIn("data:", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_api_routes_strict_csp(self) -> None:
        """API routes must enforce strict CSP."""
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; base-uri 'none';")


class TestISS04CORSConfiguration(unittest.TestCase):
    """Test ISS-04: CORS configuration defaults and credentials safety."""

    def test_cors_default_empty_origins_no_headers(self) -> None:
        """Requirement: Default to an empty allowed-origins list so current behavior does not change."""
        with patch.dict(os.environ, {"PROMPTGUARD_CORS_ORIGINS": ""}):
            app = create_fastapi_app()
            client = TestClient(app)
            resp = client.get("/health", headers={"Origin": "https://untrusted.com"})
            self.assertNotIn("access-control-allow-origin", resp.headers)

    def test_cors_configured_origin_allowed(self) -> None:
        """Configured origins are properly allowed."""
        with patch.dict(os.environ, {"PROMPTGUARD_CORS_ORIGINS": "https://dashboard.promptguard.io,https://partner.com"}):
            app = create_fastapi_app()
            client = TestClient(app)
            resp = client.get("/health", headers={"Origin": "https://dashboard.promptguard.io"})
            self.assertEqual(resp.headers.get("access-control-allow-origin"), "https://dashboard.promptguard.io")

    def test_cors_wildcard_never_allows_credentials(self) -> None:
        """Requirement: Never use '*' together with credentials."""
        with patch.dict(os.environ, {"PROMPTGUARD_CORS_ORIGINS": "*"}):
            app = create_fastapi_app()
            client = TestClient(app)
            resp = client.get("/health", headers={"Origin": "https://any.com"})
            self.assertEqual(resp.headers.get("access-control-allow-origin"), "*")
            self.assertNotEqual(resp.headers.get("access-control-allow-credentials"), "true")


class TestISS01ConfigValidator(unittest.TestCase):
    """Test ISS-01: Config validator fail-fast vs non-blocking warnings."""

    def test_valid_config_loads_defaults(self) -> None:
        cfg = AppConfig()
        self.assertIsInstance(cfg.port, int)
        self.assertIsInstance(cfg.rate_limit_requests, int)
        self.assertIsInstance(cfg.cors_origins, list)

    def test_malformed_port_raises_configuration_error(self) -> None:
        with patch.dict(os.environ, {"PROMPTGUARD_PORT": "invalid_not_a_port"}):
            with self.assertRaises(ConfigurationError):
                AppConfig()

    def test_missing_optional_variables_only_warn(self) -> None:
        """Requirement: Must only warn for missing new-feature variables and must never block startup."""
        with patch.dict(os.environ, {"GOOGLE_CLIENT_ID": "", "PROMPTGUARD_JWT_SECRET": ""}):
            cfg = AppConfig()
            self.assertGreater(len(cfg.warnings), 0)
            self.assertTrue(any("GOOGLE_CLIENT_ID" in w for w in cfg.warnings))


class TestISS05TemplateCache(unittest.TestCase):
    """Test ISS-05: In-memory template caching."""

    def test_template_content_cached(self) -> None:
        content1 = _get_page_content()
        content2 = _get_page_content()
        self.assertIs(content1, content2)
        self.assertEqual(len(content1), _PAGE_PATH.stat().st_size)


if __name__ == "__main__":
    unittest.main()
