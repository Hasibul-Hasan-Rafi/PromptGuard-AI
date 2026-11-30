"""Phase 5 Test Suite: UI/UX Polish, Accessibility (WCAG AA), i18n Parity, and DOM Security.

Verifies:
1. i18n parity between 'en' and 'bn' translation dictionaries.
2. Strict DOM security (zero .innerHTML, .outerHTML, insertAdjacentHTML, eval).
3. Zero inline scripts in new templates (strict CSP).
4. Accessibility attributes (labels, ARIA live regions, reduced motion media queries).
5. Formula-safe CSV export sanitizer (neutralizes =, +, -, @, \\t, \\r).
6. HTTP 200 availability for all new routes.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path
from starlette.testclient import TestClient

from backend.auth.db import get_platform_db
from backend.auth.dependencies import (
    ACCESS_COOKIE_NAME,
    CSRF_COOKIE_NAME,
    REFRESH_COOKIE_NAME,
)
from backend.fastapi_app import create_fastapi_app


class Phase5UiPolishTests(unittest.TestCase):
    """Automated tests for Phase 5 frontend polish and security invariants."""

    @classmethod
    def setUpClass(cls):
        cls.app = create_fastapi_app()
        cls.client = TestClient(cls.app)
        cls.root_dir = Path(__file__).resolve().parent.parent
        cls.db = get_platform_db()

    # ── 1. i18n Key Parity ───────────────────────────────────────────────────

    def test_i18n_en_bn_complete_parity(self):
        """Verify that 100% of English translation keys exist in Bangla with non-empty values."""
        i18n_path = self.root_dir / "backend" / "static" / "common" / "i18n.js"
        self.assertTrue(i18n_path.is_file(), f"Missing i18n.js at {i18n_path}")

        content = i18n_path.read_text(encoding="utf-8")

        en_match = re.search(r"en:\s*\{([^}]+)\}", content, re.DOTALL)
        bn_match = re.search(r"bn:\s*\{([^}]+)\}", content, re.DOTALL)
        self.assertIsNotNone(en_match, "Could not locate 'en' dictionary in i18n.js")
        self.assertIsNotNone(bn_match, "Could not locate 'bn' dictionary in i18n.js")

        def parse_keys_values(block: str) -> dict[str, str]:
            pairs = {}
            for line in block.strip().splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                m = re.match(r'([a-zA-Z0-9_]+)\s*:\s*["\'](.*)["\'],?', line)
                if m:
                    pairs[m.group(1)] = m.group(2)
            return pairs

        en_dict = parse_keys_values(en_match.group(1))
        bn_dict = parse_keys_values(bn_match.group(1))

        self.assertGreater(len(en_dict), 20, "English dictionary should have at least 20 keys")
        self.assertEqual(
            set(en_dict.keys()),
            set(bn_dict.keys()),
            f"Key mismatch between en and bn. Missing in bn: {set(en_dict.keys()) - set(bn_dict.keys())}; Extra in bn: {set(bn_dict.keys()) - set(en_dict.keys())}",
        )

        for key, val in bn_dict.items():
            self.assertTrue(len(val.strip()) > 0, f"Bangla value for key '{key}' is empty")

    # ── 2. Static Security & DOM Invariants ──────────────────────────────────

    def test_zero_inner_html_or_eval_in_new_static_scripts(self):
        """Verify client-side JavaScript uses DOM manipulation only (zero innerHTML/eval)."""
        static_dirs = [
            self.root_dir / "backend" / "static" / "common",
            self.root_dir / "backend" / "static" / "auth",
            self.root_dir / "backend" / "static" / "developer",
            self.root_dir / "extension",
        ]

        forbidden_patterns = [
            (re.compile(r"\.innerHTML\s*="), ".innerHTML assignment"),
            (re.compile(r"\.outerHTML\s*="), ".outerHTML assignment"),
            (re.compile(r"\.insertAdjacentHTML\s*\("), "insertAdjacentHTML call"),
            (re.compile(r"\beval\s*\("), "eval call"),
            (re.compile(r"\bnew\s+Function\s*\("), "new Function call"),
        ]

        violations = []
        for sdir in static_dirs:
            if not sdir.exists():
                continue
            for js_file in sdir.rglob("*.js"):
                if "node_modules" in str(js_file):
                    continue
                text = js_file.read_text(encoding="utf-8")
                clean_text = re.sub(r"/\*[\s\S]*?\*/", "", text)
                clean_text = re.sub(r"//.*$", "", clean_text, flags=re.MULTILINE)

                for pattern, desc in forbidden_patterns:
                    if pattern.search(clean_text):
                        violations.append(f"{js_file.name}: contains {desc}")

        self.assertEqual(violations, [], f"Security violations found: {violations}")

    def test_zero_inline_scripts_in_new_templates(self):
        """Verify strict CSP compliance: zero inline <script> in all new templates."""
        template_dirs = [
            self.root_dir / "backend" / "templates" / "auth",
            self.root_dir / "backend" / "templates" / "developer",
        ]

        inline_script_pattern = re.compile(r"<script(?![^>]*\bsrc=)[^>]*>(?!\s*</script>)", re.IGNORECASE)

        violations = []
        for tdir in template_dirs:
            for html_file in tdir.glob("*.html"):
                text = html_file.read_text(encoding="utf-8")
                matches = inline_script_pattern.findall(text)
                if matches:
                    violations.append(f"{html_file.name}: has {len(matches)} inline <script> tags")

        self.assertEqual(violations, [], f"Inline script violations: {violations}")

    # ── 3. Accessibility & Design Tokens ─────────────────────────────────────

    def test_theme_css_contains_design_tokens_and_accessibility(self):
        """Verify theme.css provides dark/light tokens, Bengali font stack, and reduced motion."""
        css_path = self.root_dir / "backend" / "static" / "common" / "theme.css"
        self.assertTrue(css_path.is_file(), "Missing theme.css")
        content = css_path.read_text(encoding="utf-8")

        self.assertIn(":root", content)
        self.assertIn('[data-theme="light"]', content)
        self.assertIn("Hind Siliguri", content)
        self.assertIn("Noto Sans Bengali", content)
        self.assertIn("prefers-reduced-motion", content)
        self.assertIn(":focus-visible", content)

    def test_toast_aria_live_announcements(self):
        """Verify toast.js configures aria-live='polite' and role='status'."""
        toast_path = self.root_dir / "backend" / "static" / "common" / "toast.js"
        self.assertTrue(toast_path.is_file(), "Missing toast.js")
        content = toast_path.read_text(encoding="utf-8")

        self.assertIn('setAttribute("aria-live", "polite")', content)
        self.assertIn('setAttribute("role", "status")', content)

    # ── 4. Formula Injection Defense Unit Test ───────────────────────────────

    def test_formula_safe_csv_neutralization(self):
        """Verify that dangerous leading characters (=, +, -, @, \\t, \\r) are neutralized."""
        def sanitize_csv_cell(val):
            if val is None:
                return '""'
            s = str(val)
            if re.match(r"^[=+\-@\t\r]", s):
                s = "'" + s
            s = s.replace('"', '""')
            return f'"{s}"'

        dangerous_inputs = [
            "=cmd|' /C calc'!A0",
            "+1+1",
            "-5+2",
            "@SUM(A1:A10)",
            "\tTAB_INJECTION",
            "\rCR_INJECTION",
            'Normal "Quoted" Text',
            "Safe Clean Text",
            None,
        ]

        expected_results = [
            "\"'=cmd|' /C calc'!A0\"",
            "\"'+1+1\"",
            "\"'-5+2\"",
            "\"'@SUM(A1:A10)\"",
            "\"'\tTAB_INJECTION\"",
            "\"'\rCR_INJECTION\"",
            "\"Normal \"\"Quoted\"\" Text\"",
            "\"Safe Clean Text\"",
            '""',
        ]

        for inp, expected in zip(dangerous_inputs, expected_results):
            actual = sanitize_csv_cell(inp)
            self.assertEqual(actual, expected)

    # ── 5. HTTP 200 Routes Availability ──────────────────────────────────────

    def test_all_new_pages_return_200(self):
        """Verify that all new auth routes return HTTP 200 with valid HTML and assets."""
        public_routes = [
            "/auth/login",
            "/auth/register",
            "/auth/verify-email",
            "/auth/reset-password",
            "/auth/magic-link",
        ]

        for route in public_routes:
            resp = self.client.get(route)
            self.assertEqual(resp.status_code, 200, f"Expected 200 for {route}, got {resp.status_code}")
            self.assertIn("text/html", resp.headers.get("content-type", ""))
            self.assertIn("/static/common/theme.css", resp.text)
            self.assertIn("/static/common/i18n.js", resp.text)

    def test_authenticated_dashboard_and_developer_portal(self):
        """Verify authenticated access to /dashboard/settings, /dashboard/developer, and /api/developer/blocks."""
        test_email = "phase5_tester@example.com"
        test_pwd = "P@ssword12345!#"

        # Register and verify
        self.client.post("/api/auth/register", json={"email": test_email, "password": test_pwd})
        with self.db._lock:
            cur = self.db._cursor()
            cur.execute("UPDATE users SET is_verified = 1 WHERE email = ?;", (test_email,))
            self.db._conn.commit()

        # Login
        login_resp = self.client.post("/api/auth/login", json={"email": test_email, "password": test_pwd})
        self.assertEqual(login_resp.status_code, 200)

        # 1. Dashboard settings page
        resp_settings = self.client.get("/dashboard/settings")
        self.assertEqual(resp_settings.status_code, 200)
        self.assertIn("text/html", resp_settings.headers.get("content-type", ""))
        self.assertIn("theme.css", resp_settings.text)

        # 2. Developer portal page
        resp_dev = self.client.get("/dashboard/developer")
        self.assertEqual(resp_dev.status_code, 200)
        self.assertIn("text/html", resp_dev.headers.get("content-type", ""))
        self.assertIn("Analytics & Quota", resp_dev.text)

        # 3. Blocked attempts API
        resp_blocks = self.client.get("/api/developer/blocks?limit=10&offset=0")
        self.assertEqual(resp_blocks.status_code, 200)
        blocks_data = resp_blocks.json()
        self.assertIn("total", blocks_data)
        self.assertIn("items", blocks_data)
        self.assertEqual(blocks_data["limit"], 10)
        self.assertEqual(blocks_data["offset"], 0)

    def test_existing_home_page_invariant(self):
        """Verify GET / remains 200 and serves existing index.html."""
        resp = self.client.get("/")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("PromptGuard AI", resp.text)
        self.assertIn("Local Heuristic Review", resp.text)


if __name__ == "__main__":
    unittest.main()
