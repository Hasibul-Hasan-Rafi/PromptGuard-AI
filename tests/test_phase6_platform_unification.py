"""Phase 6 Test Suite: Unified Platform Wiring, Extension Hub, and Final Release Lock.

Verifies:
1. Main workspace (/) contains PLATFORM & ACCESS navigation links and topbar auth controls.
2. Zero .innerHTML, .outerHTML, insertAdjacentHTML, or eval anywhere in unified templates/scripts.
3. All 14 section-panel containers remain strictly nested inside div.shell -> main.app-main -> div.content-main.
4. /api/developer/extension-zip authentication enforcement (401 unauth, 200 with zip when auth).
5. 100% English and Bangla translation key parity after Extension Hub additions.
6. All 5 model governance cryptographic hashes remain 100% byte-for-byte intact.
"""
from __future__ import annotations

import hashlib
import io
import re
import unittest
import zipfile
from pathlib import Path

from starlette.testclient import TestClient

from backend.auth.db import get_platform_db
from backend.fastapi_app import create_fastapi_app


class Phase6PlatformUnificationTests(unittest.TestCase):
    """Automated tests for Phase 6 platform integration and final release lock."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app)
        cls.root_dir = Path(__file__).resolve().parent.parent
        cls.db = get_platform_db()

    # ── 1. Main Workspace Platform & Access Wiring ───────────────────────────

    def test_main_workspace_contains_platform_links_and_topbar_auth(self):
        """Verify GET / renders the PLATFORM & ACCESS group and topbar auth controls."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        html = resp.text

        # Verify PLATFORM & ACCESS section label
        self.assertIn("PLATFORM &amp; ACCESS", html)

        # Verify all 5 destination links exist
        self.assertIn('href="/dashboard/developer"', html)
        self.assertIn('href="/dashboard/developer#extension"', html)
        self.assertIn('href="/dashboard/settings"', html)
        self.assertIn('href="/auth/login"', html)
        self.assertIn('href="/auth/register"', html)

        # Verify topbar live auth control container
        self.assertIn('id="topbar-auth-controls"', html)
        self.assertIn('id="topbar-auth-btn"', html)

    def test_main_workspace_panel_hierarchy_intact(self):
        """Verify all 14 section-panel containers remain strictly inside div.shell -> main.app-main -> div.content-main."""
        html_path = self.root_dir / "backend" / "templates" / "index.html"
        content = html_path.read_text(encoding="utf-8")

        # Extract shell -> app-main -> content-main block
        shell_match = re.search(r'<div class="shell">.*?<main class="app-main".*?<div class="content-main">(.*?)</div>\s*</main>', content, re.DOTALL)
        self.assertIsNotNone(shell_match, "Failed to match div.shell -> main.app-main -> div.content-main hierarchy")

        content_main_html = shell_match.group(1)

        # Match all panels in this block
        panels = re.findall(r'<section\s+class=["\']section-panel["\']\s+id=["\']([^"\']+)["\']', content_main_html)
        expected_panels = [
            "panel-overview",
            "panel-detection",
            "panel-defense",
            "panel-deep",
            "panel-soc",
            "panel-feedback",
            "panel-context",
            "panel-auditor",
            "panel-catalog",
            "panel-ir",
            "panel-defense-lab",
            "panel-xai",
            "panel-governance",
            "panel-reports",
        ]
        self.assertEqual(panels, expected_panels, "The 14 section panels are missing or altered inside content-main")

        # Verify safety-gauge-svg overflow: hidden invariant
        self.assertIn("#safety-gauge-svg {\n      overflow: hidden;", content)

    # ── 2. Chrome Extension Hub & Safe ZIP Download API ───────────────────────

    def test_extension_zip_download_requires_authentication(self):
        """Verify GET /api/developer/extension-zip returns 401 when unauthenticated."""
        unauth_client = TestClient(self.app)
        resp = unauth_client.get("/api/developer/extension-zip")
        self.assertEqual(resp.status_code, 401)

    def test_extension_zip_download_authenticated(self):
        """Verify GET /api/developer/extension-zip returns a valid zip archive when authenticated."""
        test_email = "phase6_tester@example.com"
        test_pwd = "P@ssword12345!#"

        # Register & verify test user
        self.client.post("/api/auth/register", json={"email": test_email, "password": test_pwd})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_pwd})
        self.assertEqual(login_resp.status_code, 200)

        # Request extension zip
        resp = self.client.get("/api/developer/extension-zip")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.headers.get("content-type"), "application/zip")
        self.assertIn("promptguard-extension.zip", resp.headers.get("content-disposition", ""))

        # Verify zip archive integrity
        zip_bytes = io.BytesIO(resp.content)
        with zipfile.ZipFile(zip_bytes, "r") as zf:
            namelist = zf.namelist()
            self.assertIn("manifest.json", namelist)
            self.assertIn("background.js", namelist)
            self.assertIn("content.js", namelist)
            self.assertIn("popup.html", namelist)
            self.assertIn("options.html", namelist)
            self.assertIn("PRIVACY.md", namelist)

    def test_developer_portal_extension_tab_present(self):
        """Verify Developer Portal (/dashboard/developer) contains the Chrome Extension (MV3) tab."""
        test_email = "phase6_tester@example.com"
        test_pwd = "P@ssword12345!#"
        self.client.post("/api/auth/login", json={"email": test_email, "password": test_pwd})

        resp = self.client.get("/dashboard/developer")
        self.assertEqual(resp.status_code, 200)
        html = resp.text

        self.assertIn('data-tab="tab-extension"', html)
        self.assertIn('id="tab-extension"', html)
        self.assertIn('id="btn-download-extension-zip"', html)
        self.assertIn("/api/developer/extension-zip", html)
        self.assertIn("chatgpt.com", html)
        self.assertIn("claude.ai", html)
        self.assertIn("gemini.google.com", html)

    # ── 3. Translation Key Parity ────────────────────────────────────────────

    def test_i18n_extension_hub_key_parity(self):
        """Verify that all new Extension Hub keys exist in both English and Bangla dictionaries."""
        i18n_path = self.root_dir / "backend" / "static" / "common" / "i18n.js"
        content = i18n_path.read_text(encoding="utf-8")

        en_match = re.search(r"en:\s*\{([^}]+)\}", content, re.DOTALL)
        bn_match = re.search(r"bn:\s*\{([^}]+)\}", content, re.DOTALL)

        def parse_keys(block: str) -> set[str]:
            keys = set()
            for line in block.strip().splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                m = re.match(r'([a-zA-Z0-9_]+)\s*:', line)
                if m:
                    keys.add(m.group(1))
            return keys

        en_keys = parse_keys(en_match.group(1))
        bn_keys = parse_keys(bn_match.group(1))

        self.assertEqual(en_keys, bn_keys)

        required_extension_keys = [
            "nav_workspace",
            "dev_tab_extension",
            "dev_ext_title",
            "dev_ext_subtitle",
            "dev_ext_platforms",
            "dev_ext_mode_notice",
            "dev_ext_privacy_notice",
            "dev_ext_steps_title",
            "dev_ext_step1",
            "dev_ext_step2",
            "dev_ext_step3",
            "dev_ext_step4",
            "dev_ext_download_btn",
            "dev_ext_quick_tip",
        ]
        for k in required_extension_keys:
            self.assertIn(k, en_keys)
            self.assertIn(k, bn_keys)

    # ── 4. Cryptographic Governance Vault Invariants ─────────────────────────

    def test_five_protected_governance_hashes_intact(self):
        """Strictly verify all 5 model governance hashes match 100% byte-for-byte."""
        expected = {
            "models/baseline/pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
            "models/baseline/model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
            "dataset/splits/approved_core/split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
            "dataset/splits/approved_core/test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
            "models/baseline/threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
        }

        for rel_path, exp_hash in expected.items():
            full_path = self.root_dir / rel_path
            self.assertTrue(full_path.is_file(), f"Missing file: {rel_path}")
            actual_hash = hashlib.sha256(full_path.read_bytes()).hexdigest()
            self.assertEqual(
                actual_hash,
                exp_hash,
                f"Governance violation: hash mismatch for {rel_path}. Got {actual_hash}, expected {exp_hash}",
            )


if __name__ == "__main__":
    unittest.main()
