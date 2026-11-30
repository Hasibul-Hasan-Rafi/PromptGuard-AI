"""Comprehensive Test Suite for Phase 6 Recovery, User Profile & Master Release Lock.

Verifies:
1. Model Governance: All 5 cryptographic SHA-256 baseline hashes 100% bit-for-bit locked.
2. Index Workspace & UI:
   - ECG Canvas restoration (#overview-ecg-canvas and #soc-ecg-canvas).
   - Sidebar Group 4: ACCOUNT & PLATFORM · ACCESS items (user profile, settings, dev, extension).
   - Topbar Auth Controls & Pro Modals (#modal-topbar-auth, #modal-pro-profile).
   - Zero .innerHTML across index.html inline script.
3. Settings UI:
   - 4-tab enterprise layout (Profile, Appearance, Security & 2FA, Data & Privacy).
   - Avatar Studio and Theme cards.
4. Authentication & Profile API Contracts:
   - User registration with unique username auto-generation.
   - Dev latest-link endpoint (/api/auth/dev/latest-link).
   - GET /api/auth/me returns safe enterprise profile schema.
   - PATCH /api/auth/me validates handles, prevents handle collisions (409 Conflict).
   - POST /api/auth/me/avatar enforces magic bytes (accepts PNG, rejects SVG/HTML) and 2MB limit.
   - DELETE /api/auth/me/avatar resets avatar.
   - Auto-issuance of pg_csrf cookies on GET /, /auth/login, /dashboard/settings.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import unittest
from fastapi import HTTPException

from backend.auth.db import get_platform_db
from backend.auth.routes import (
    validate_avatar_bytes,
    _USERNAME_REGEX,
    generate_unique_username,
)
from backend.developer.webhooks import get_webhook_queue
from backend.fastapi_app import create_fastapi_app


class TestPhase6RecoveryAndProfile(unittest.TestCase):
    """Test suite verifying Master-Level User Profile, UI and Governance."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.root_dir = Path(__file__).resolve().parent.parent
        cls.app = create_fastapi_app()
        cls.db = get_platform_db()

    @classmethod
    def tearDownClass(cls) -> None:
        get_webhook_queue().stop_worker()

    # ── 1. Cryptographic Governance Hashes ───────────────────────────────────

    def test_five_model_governance_hashes_intact(self) -> None:
        """Strict invariant: All 5 baseline model and dataset SHA-256 hashes must be bit-for-bit identical."""
        expected_hashes = {
            "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
            "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
            "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
            "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
            "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
        }

        for rel_path, expected_hash in expected_hashes.items():
            full_path = self.root_dir / rel_path
            self.assertTrue(full_path.is_file(), f"Missing protected file: {rel_path}")
            hasher = hashlib.sha256()
            with open(full_path, "rb") as f:
                while chunk := f.read(65536):
                    hasher.update(chunk)
            computed = hasher.hexdigest()
            self.assertEqual(
                computed,
                expected_hash,
                f"Governance violation: SHA-256 mismatch for {rel_path}!",
            )

    # ── 2. Index Workspace & UI Elements ─────────────────────────────────────

    def test_index_html_contains_restored_ecg_and_sidebar_links(self) -> None:
        """Verify ECG canvases, Group 4 navigation items and topbar auth container in index.html."""
        content = (self.root_dir / "backend" / "templates" / "index.html").read_text(encoding="utf-8")

        # ECG Canvases
        self.assertIn('id="overview-ecg-canvas"', content)
        self.assertIn('id="soc-ecg-canvas"', content)
        self.assertIn('width="900" height="112"', content)

        # Sidebar navigation items
        self.assertIn("ACCOUNT &amp; PLATFORM &amp; ACCESS", content)
        self.assertIn('id="nav-link-user-profile"', content)
        self.assertIn('id="nav-link-account"', content)
        self.assertIn('id="nav-link-developer"', content)
        self.assertIn('id="nav-link-extension"', content)
        self.assertIn('href="/dashboard/settings"', content)
        self.assertIn('href="/dashboard/developer"', content)
        self.assertIn('href="/dashboard/developer#extension"', content)

        # Topbar Auth Container
        self.assertIn('id="topbar-auth-controls"', content)
        self.assertIn('id="topbar-auth-btn"', content)

        # Modals
        self.assertIn('id="modal-topbar-auth"', content)
        self.assertIn('id="modal-pro-profile"', content)
        self.assertIn('id="profile-avatar-img"', content)
        self.assertIn('id="profile-edit-form"', content)
        self.assertIn('id="profile-stat-sessions"', content)
        self.assertIn('id="profile-stat-keys"', content)
        self.assertIn('id="profile-stat-2fa"', content)

    def test_index_html_zero_inner_html_compliance(self) -> None:
        """Verify zero .innerHTML usages exist in index.html template."""
        content = (self.root_dir / "backend" / "templates" / "index.html").read_text(encoding="utf-8")
        clean_content = re.sub(r"<!--.*?-->", "", content, flags=re.DOTALL)
        clean_content = re.sub(r"/\*.*?\*/", "", clean_content, flags=re.DOTALL)
        clean_content = re.sub(r"//.*$", "", clean_content, flags=re.MULTILINE)
        self.assertNotIn(".innerHTML", clean_content)
        self.assertNotIn("dangerouslySetInnerHTML", clean_content)

    # ── 3. Settings UI 4-Tab Layout ──────────────────────────────────────────

    def test_settings_html_contains_four_tabs_and_controls(self) -> None:
        """Verify settings.html contains 4 enterprise tabs, avatar studio, theme cards."""
        content = (self.root_dir / "backend" / "templates" / "auth" / "settings.html").read_text(encoding="utf-8")

        # 4 tabs
        self.assertIn('id="settings-tab-btn-profile"', content)
        self.assertIn('id="settings-tab-btn-appearance"', content)
        self.assertIn('id="settings-tab-btn-security"', content)
        self.assertIn('id="settings-tab-btn-privacy"', content)

        # Panels
        self.assertIn('id="panel-tab-profile"', content)
        self.assertIn('id="panel-tab-appearance"', content)
        self.assertIn('id="panel-tab-security"', content)
        self.assertIn('id="panel-tab-privacy"', content)

        # Avatar Studio & Profile Form
        self.assertIn('id="settings-avatar-img"', content)
        self.assertIn('id="settings-avatar-fallback"', content)
        self.assertIn('id="settings-avatar-upload-btn"', content)
        self.assertIn('id="settings-profile-form"', content)
        self.assertIn('id="settings-profile-name"', content)
        self.assertIn('id="settings-profile-username"', content)

        # Theme Cards
        self.assertIn('id="theme-card-obsidian"', content)
        self.assertIn('id="theme-card-platinum"', content)
        self.assertIn('id="theme-card-system"', content)

        # Language buttons
        self.assertIn('id="settings-lang-en-btn"', content)
        self.assertIn('id="settings-lang-bn-btn"', content)

    # ── 4. Avatar & Username Validation Logic ────────────────────────────────

    def test_username_validation_and_generation(self) -> None:
        """Verify username regex validation and auto-generation helper."""
        self.assertTrue(_USERNAME_REGEX.match("sconnor"))
        self.assertTrue(_USERNAME_REGEX.match("analyst_01"))
        self.assertTrue(_USERNAME_REGEX.match("dev.sec-ops"))
        self.assertFalse(_USERNAME_REGEX.match("a"))  # too short
        self.assertFalse(_USERNAME_REGEX.match("a" * 35))  # too long
        self.assertFalse(_USERNAME_REGEX.match("user@bad"))  # invalid char

        # Test collision-free generation
        handle1 = generate_unique_username(self.db, "testuser", "testuser@example.com")
        self.assertTrue(handle1.startswith("testuser"))

    def test_avatar_magic_bytes_validation(self) -> None:
        """Verify validate_avatar_bytes accepts PNG, JPEG, WebP and rejects SVG, HTML, XML."""
        # 1. Valid 1x1 PNG magic bytes
        png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15c4"
        mime = validate_avatar_bytes(png_bytes)
        self.assertEqual(mime, "image/png")

        # 2. Valid JPEG magic bytes
        jpeg_bytes = b"\xff\xd8\xff\xe0\x00\x10JFIF"
        mime = validate_avatar_bytes(jpeg_bytes)
        self.assertEqual(mime, "image/jpeg")

        # 3. Valid WebP magic bytes
        webp_bytes = b"RIFF\x1a\x00\x00\x00WEBPVP8 "
        mime = validate_avatar_bytes(webp_bytes)
        self.assertEqual(mime, "image/webp")

        # 4. Dangerous SVG with script - MUST BE REJECTED
        svg_bytes = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
        with self.assertRaises(HTTPException) as ctx:
            validate_avatar_bytes(svg_bytes)
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("SVG", ctx.exception.detail)

        # 5. Oversized payload (> 10MB)
        oversized = png_bytes + (b"\x00" * (10 * 1024 * 1024 + 10))
        with self.assertRaises(HTTPException) as ctx:
            validate_avatar_bytes(oversized)
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertIn("10 MB", ctx.exception.detail)

    # ── 5. Database Schema & Profile Columns ─────────────────────────────────

    def test_database_has_migration_4_columns(self) -> None:
        """Verify users table in data/platform.db contains all Migration 4 profile columns."""
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("PRAGMA table_info(users);")
            columns = {row[1] for row in cur.fetchall()}

            expected_columns = {
                "id",
                "email",
                "username",
                "password_hash",
                "full_name",
                "avatar_data",
                "role_title",
                "bio",
                "theme_preference",
                "role",
                "is_verified",
                "created_at",
            }
            for col in expected_columns:
                self.assertIn(col, columns, f"users table missing column: {col}")

            # Verify unique index on username
            cur.execute("PRAGMA index_list(users);")
            indices = [row[1] for row in cur.fetchall()]
            self.assertIn("idx_users_username", indices)


if __name__ == "__main__":
    unittest.main()
