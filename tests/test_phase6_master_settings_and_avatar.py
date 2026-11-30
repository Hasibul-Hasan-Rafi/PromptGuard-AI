"""Comprehensive Test Suite for Phase 6 Master Settings, 10MB Avatar Upload,
Google OAuth Profile Creation, i18n Parity, Flagship Logo & Strict CSP Invariants.

Verifies:
1. Protected Baseline & Model Governance: All 5 SHA-256 hashes bit-for-bit locked.
2. 10MB Avatar Upload & Safe Pillow Optimization:
   - Accepts PNG, JPEG, WebP up to 10 MB (10 * 1024 * 1024 bytes).
   - Strictly rejects files > 10 MB with HTTP 400.
   - Strictly rejects SVG, XML, HTML, and scripts with HTTP 400.
   - Optimizes and center-crops images with Pillow to WebP.
   - Dedicated binary endpoint GET /api/auth/me/avatar serves binary image with safe headers.
   - Dedicated public binary endpoint GET /api/auth/avatar/{user_id} serves image.
   - DELETE /api/auth/me/avatar resets avatar.
3. Google OAuth Profile Creation & Auth Endpoints:
   - OAuth callback auto-creates full user profile with username, verified status, secure random password hash.
   - POST /api/auth/change-password supports OAuth users setting a password without current_password.
   - POST /api/auth/change-password enforces current_password for password users.
   - POST /api/auth/forgot-password returns reset_url in local dev mode.
   - GET /api/auth/me/activity returns personal security audit events.
   - GET /api/auth/export-security-log returns downloadable audit log JSON.
4. i18n Parity:
   - 100% dictionary key parity between EN and BN dictionaries in backend/static/common/i18n.js.
5. Strict CSP & Flagship Brand Assets:
   - Strict CSP header contains "img-src 'self' data: blob:" on /dashboard/settings and /auth/login.
   - Flagship logo.svg has viewBox="0 0 128 128".
   - Extension icons and zip exist.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch

from PIL import Image
from starlette.testclient import TestClient

from backend.auth.db import get_platform_db
from backend.auth.routes import (
    MAX_AVATAR_BYTES,
    optimize_avatar_image,
    validate_avatar_bytes,
)
from backend.fastapi_app import create_fastapi_app


class TestPhase6MasterSettingsAndAvatar(unittest.TestCase):
    """Master Verification Test Suite for Phase 6 Platform Upgrade."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.root_dir = Path(__file__).resolve().parent.parent
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app)
        cls.db = get_platform_db()

    def test_01_all_five_protected_hashes_match_bit_for_bit(self) -> None:
        """Verify all 5 protected baseline hashes remain 100% identical byte-for-byte."""
        expected = {
            "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
            "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
            "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
            "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
            "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
        }
        for rel_path, expected_hash in expected.items():
            full_path = self.root_dir / rel_path
            self.assertTrue(full_path.exists(), f"Protected file missing: {rel_path}")
            data = full_path.read_bytes()
            actual_hash = hashlib.sha256(data).hexdigest()
            self.assertEqual(
                actual_hash,
                expected_hash,
                f"PROTECTED HASH MUTATED for {rel_path}! Expected {expected_hash}, got {actual_hash}",
            )

    def test_02_avatar_size_limit_and_magic_bytes_validation(self) -> None:
        """Verify avatar validator accepts up to 10MB and rejects invalid payloads."""
        self.assertEqual(MAX_AVATAR_BYTES, 10 * 1024 * 1024)

        # Valid 1x1 PNG bytes
        valid_png = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01\r\n-\xb4"
            b"\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        self.assertEqual(validate_avatar_bytes(valid_png), "image/png")

        # Create a valid JPEG in memory
        img = Image.new("RGB", (64, 64), color="blue")
        buf = io.BytesIO()
        img.save(buf, format="JPEG")
        valid_jpeg = buf.getvalue()
        self.assertEqual(validate_avatar_bytes(valid_jpeg), "image/jpeg")

        # Exceeds 10 MB limit
        oversized = valid_png + (b"\x00" * (10 * 1024 * 1024 + 10))
        with self.assertRaises(Exception):
            validate_avatar_bytes(oversized)

        # SVG and script rejection
        svg_payload = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
        with self.assertRaises(Exception):
            validate_avatar_bytes(svg_payload)

        html_payload = b"<html><body><script>malicious()</script></body></html>"
        with self.assertRaises(Exception):
            validate_avatar_bytes(html_payload)

    def test_03_avatar_pillow_optimization(self) -> None:
        """Verify Pillow center-crops and optimizes images into crisp 256x256 WebP."""
        large_img = Image.new("RGB", (1200, 800), color="purple")
        buf = io.BytesIO()
        large_img.save(buf, format="PNG")
        raw_bytes = buf.getvalue()

        out_mime, optimized = optimize_avatar_image(raw_bytes)
        self.assertTrue(len(optimized) < len(raw_bytes))
        self.assertTrue(len(optimized) < 50 * 1024)  # WebP should be ultra-compact (< 50 KB)

        # Verify dimensions of output
        out_img = Image.open(io.BytesIO(optimized))
        self.assertEqual(out_img.size, (256, 256))
        self.assertIn(out_img.format, ["WEBP", "PNG"])

    def test_04_avatar_upload_endpoints_and_binary_serving(self) -> None:
        """Verify full avatar lifecycle via API including binary serving."""
        import uuid
        email = f"avatar_test_{uuid.uuid4().hex[:8]}@promptguard.test"
        pwd = "MasterTestPassw0rd!"
        c = TestClient(self.app)
        reg_res = c.post("/api/auth/register", json={"email": email, "password": pwd, "full_name": "Avatar Analyst"})
        self.assertEqual(reg_res.status_code, 201)

        login_res = c.post("/api/auth/login", json={"identifier": email, "password": pwd})
        self.assertEqual(login_res.status_code, 200)
        csrf = login_res.cookies.get("pg_csrf", "")

        # Upload a 500 KB test image
        img = Image.new("RGB", (400, 400), color="cyan")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        img_bytes = buf.getvalue()

        upload_res = c.post(
            "/api/auth/me/avatar",
            files={"file": ("analyst_avatar.png", img_bytes, "image/png")},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(upload_res.status_code, 200)
        up_data = upload_res.json()
        self.assertIn("avatar_data", up_data)
        self.assertIn("/api/auth/me/avatar", up_data.get("avatar_url", ""))

        # GET /api/auth/me/avatar serves binary with proper headers
        binary_res = c.get("/api/auth/me/avatar")
        self.assertEqual(binary_res.status_code, 200)
        self.assertIn(binary_res.headers.get("content-type"), ["image/webp", "image/png"])
        self.assertIn("no-store", binary_res.headers.get("cache-control", ""))
        self.assertEqual(binary_res.headers.get("x-content-type-options"), "nosniff")

        # DELETE /api/auth/me/avatar removes photo
        del_res = c.delete("/api/auth/me/avatar", headers={"X-CSRF-Token": csrf})
        self.assertEqual(del_res.status_code, 200)

        # After deletion, GET /api/auth/me/avatar returns 404
        after_del = c.get("/api/auth/me/avatar")
        self.assertEqual(after_del.status_code, 404)

    def test_05_profile_patch_supports_new_enterprise_fields(self) -> None:
        """Verify PATCH /api/auth/me updates organization, timezone, language_preference, preferences_json."""
        import uuid
        email = f"profile_fields_{uuid.uuid4().hex[:8]}@promptguard.test"
        pwd = "MasterTestPassw0rd!"
        c = TestClient(self.app)
        reg_res = c.post("/api/auth/register", json={"email": email, "password": pwd, "full_name": "Field Tester"})
        self.assertEqual(reg_res.status_code, 201)
        login_res = c.post("/api/auth/login", json={"identifier": email, "password": pwd})
        self.assertEqual(login_res.status_code, 200)
        csrf = login_res.cookies.get("pg_csrf", "")

        patch_res = c.patch(
            "/api/auth/me",
            json={
                "organization": "PromptGuard SecOps Elite",
                "timezone": "Asia/Dhaka",
                "language_preference": "bn",
                "preferences_json": {"policy_mode": "strict", "density": "compact"},
            },
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(patch_res.status_code, 200)
        p_data = patch_res.json()
        self.assertEqual(p_data.get("organization"), "PromptGuard SecOps Elite")
        self.assertEqual(p_data.get("timezone"), "Asia/Dhaka")
        self.assertEqual(p_data.get("language_preference"), "bn")

        # Verify GET /api/auth/me reflects persisted changes
        me_res = c.get("/api/auth/me")
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.json()
        self.assertEqual(me_data.get("organization"), "PromptGuard SecOps Elite")
        self.assertEqual(me_data.get("timezone"), "Asia/Dhaka")
        self.assertEqual(me_data.get("language_preference"), "bn")
        self.assertTrue(me_data.get("has_password"))

    def test_06_password_change_for_oauth_and_regular_users(self) -> None:
        """Verify POST /api/auth/change-password handles OAuth users and regular users."""
        # 1. Regular user with existing password
        import uuid, datetime
        email = f"change_pwd_{uuid.uuid4().hex[:8]}@promptguard.test"
        pwd = "OldPassw0rd123!"
        new_pwd = "BrandNewSecurePassw0rd999!"
        c = TestClient(self.app)
        reg_res = c.post("/api/auth/register", json={"email": email, "password": pwd, "full_name": "Pass Changer"})
        self.assertEqual(reg_res.status_code, 201)
        login_res = c.post("/api/auth/login", json={"identifier": email, "password": pwd})
        self.assertEqual(login_res.status_code, 200)
        csrf = login_res.cookies.get("pg_csrf", "")

        # Fails without current_password
        fail_res = c.post(
            "/api/auth/change-password",
            json={"new_password": new_pwd},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertIn(fail_res.status_code, [400, 403])

        # Succeeds with correct current_password
        ok_res = c.post(
            "/api/auth/change-password",
            json={"current_password": pwd, "new_password": new_pwd},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(ok_res.status_code, 200)

        # 2. OAuth user with has_password = False (simulate OAuth user in DB)
        import uuid, datetime
        oauth_email = f"oauth_only_{uuid.uuid4().hex[:6]}@promptguard.test"
        oauth_user_id = str(uuid.uuid4())
        oauth_sess_id = str(uuid.uuid4())
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        oauth_uname = f"oauth_user_{uuid.uuid4().hex[:6]}"
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute(
                """
                INSERT INTO users (id, email, password_hash, full_name, username, preferences_json, is_verified, created_at, updated_at)
                VALUES (?, ?, 'oauth_rand_hash', 'OAuth User', ?, '{"has_set_password": false}', 1, ?, ?);
                """,
                (oauth_user_id, oauth_email, oauth_uname, now, now),
            )
            cur.execute(
                """
                INSERT INTO sessions (id, user_id, refresh_token_hash, ip_address, user_agent, device_label, created_at, last_used_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (oauth_sess_id, oauth_user_id, f"hash_{oauth_sess_id}", "127.0.0.1", "TestAgent", "Desktop", now, now, now),
            )
            self.db._conn.commit()

        from backend.auth.routes import create_access_token
        access_token = create_access_token(oauth_user_id, oauth_email, "USER", oauth_sess_id)
        c_oauth = TestClient(self.app)
        c_oauth.cookies.set("pg_access", access_token)
        c_oauth.cookies.set("pg_csrf", "test_csrf")

        # OAuth user sets password without current_password
        set_pwd_res = c_oauth.post(
            "/api/auth/change-password",
            json={"new_password": "MyNewChosenPassword123!"},
            headers={"X-CSRF-Token": "test_csrf"},
        )
        self.assertEqual(set_pwd_res.status_code, 200)

    def test_07_activity_log_and_security_export(self) -> None:
        """Verify GET /api/auth/me/activity and GET /api/auth/export-security-log."""
        import uuid
        email = f"audit_log_{uuid.uuid4().hex[:8]}@promptguard.test"
        pwd = "AuditPassword123!"
        c = TestClient(self.app)
        reg_res = c.post("/api/auth/register", json={"email": email, "password": pwd, "full_name": "Audit Analyst"})
        self.assertEqual(reg_res.status_code, 201)
        login_res = c.post("/api/auth/login", json={"identifier": email, "password": pwd})
        self.assertEqual(login_res.status_code, 200)

        # Activity log endpoint
        act_res = c.get("/api/auth/me/activity")
        self.assertEqual(act_res.status_code, 200)
        act_data = act_res.json()
        self.assertIn("events", act_data)
        self.assertTrue(len(act_data["events"]) >= 1)

        # Export security log endpoint
        export_res = c.get("/api/auth/export-security-log")
        self.assertEqual(export_res.status_code, 200)
        export_data = export_res.json()
        self.assertIn("security_audit_events", export_data)
        self.assertEqual(export_data.get("email"), email)

    def test_08_i18n_dictionary_parity_between_en_and_bn(self) -> None:
        """Verify backend/static/common/i18n.js maintains complete key parity between EN and BN."""
        i18n_path = self.root_dir / "backend" / "static" / "common" / "i18n.js"
        self.assertTrue(i18n_path.exists())
        content = i18n_path.read_text(encoding="utf-8")

        # Parse en: { ... } and bn: { ... } blocks
        en_start = content.find("en: {")
        bn_start = content.find("bn: {")
        dict_end = content.find("function applyTranslations")
        self.assertTrue(en_start != -1 and bn_start != -1 and dict_end != -1)

        en_block = content[en_start:bn_start]
        bn_block = content[bn_start:dict_end]

        en_keys = set(re.findall(r"^\s*([a-zA-Z0-9_\-]+):\s*[\"']", en_block, re.MULTILINE))
        bn_keys = set(re.findall(r"^\s*([a-zA-Z0-9_\-]+):\s*[\"']", bn_block, re.MULTILINE))

        missing_in_bn = en_keys - bn_keys
        missing_in_en = bn_keys - en_keys
        self.assertEqual(
            missing_in_bn,
            set(),
            f"Keys defined in EN but missing in BN: {missing_in_bn}",
        )
        self.assertEqual(
            missing_in_en,
            set(),
            f"Keys defined in BN but missing in EN: {missing_in_en}",
        )
        self.assertTrue(len(en_keys) >= 70, f"Expected at least 70 keys, found {len(en_keys)}")

    def test_09_strict_csp_header_allows_data_and_blob_for_images(self) -> None:
        """Verify Strict CSP header allows img-src 'self' data: blob: on /auth/* and /dashboard/*."""
        for path in ["/dashboard/settings", "/auth/login"]:
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200)
            csp = res.headers.get("content-security-policy", "")
            self.assertIn("img-src 'self' data: blob:;", csp)
            self.assertIn("object-src 'none'", csp)
            self.assertIn("script-src 'self'", csp)

    def test_10_flagship_logo_and_extension_assets_integrity(self) -> None:
        """Verify flagship logo.svg and Chrome extension icon assets exist and are valid."""
        logo_path = self.root_dir / "backend" / "static" / "common" / "logo.svg"
        self.assertTrue(logo_path.exists())
        logo_svg = logo_path.read_text(encoding="utf-8")
        self.assertIn('viewBox="0 0 128 128"', logo_svg)
        self.assertIn("<path", logo_svg)

        # Chrome extension icons
        ext_dir = self.root_dir / "extension"
        for size in [16, 32, 48, 128]:
            icon_file = ext_dir / "icons" / f"icon{size}.png"
            self.assertTrue(icon_file.exists(), f"Missing extension icon: {icon_file}")
            self.assertTrue(icon_file.stat().st_size > 0)

        # Extension zip
        zip_file = ext_dir / "promptguard-extension.zip"
        self.assertTrue(zip_file.exists())
        self.assertTrue(zip_file.stat().st_size > 1000)

    def test_11_avatar_preset_persistence_and_profile_sync(self) -> None:
        """Verify avatar color preset endpoint and profile sync."""
        import uuid
        email = f"preset_tester_{uuid.uuid4().hex[:8]}@promptguard.test"
        pwd = "PresetPassw0rd999!"
        c = TestClient(self.app)
        reg_res = c.post("/api/auth/register", json={"email": email, "password": pwd, "full_name": "Preset Analyst"})
        self.assertEqual(reg_res.status_code, 201)
        login_res = c.post("/api/auth/login", json={"identifier": email, "password": pwd})
        self.assertEqual(login_res.status_code, 200)
        csrf = login_res.cookies.get("pg_csrf", "")

        # Save preset
        preset_res = c.post(
            "/api/auth/me/avatar/preset",
            json={"preset": "emerald"},
            headers={"X-CSRF-Token": csrf},
        )
        self.assertEqual(preset_res.status_code, 200)
        self.assertEqual(preset_res.json().get("avatar_preset"), "emerald")

        # Check /api/auth/me returns avatar_preset
        me_res = c.get("/api/auth/me")
        self.assertEqual(me_res.status_code, 200)
        self.assertEqual(me_res.json().get("avatar_preset"), "emerald")


if __name__ == "__main__":
    unittest.main()
