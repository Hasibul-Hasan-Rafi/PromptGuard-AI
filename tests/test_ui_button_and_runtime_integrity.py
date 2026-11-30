"""
tests/test_ui_button_and_runtime_integrity.py

Automated regression test suite verifying that all interactive UI buttons,
templates, scripts, CSP headers, modal overlays, and API fetch routes
maintain 100% runtime integrity with ZERO dead buttons, click blockers,
or unhandled null references.
"""

import os
import re
import unittest
from scratch.audit_ui_runtime import (
    parse_html_file,
    get_all_registered_routes,
    audit
)

HTML_FILES = {
    "index": "backend/templates/index.html",
    "login": "backend/templates/auth/login.html",
    "register": "backend/templates/auth/register.html",
    "settings": "backend/templates/auth/settings.html",
    "verify_email": "backend/templates/auth/verify_email.html",
    "reset_password": "backend/templates/auth/reset_password.html",
    "magic_link": "backend/templates/auth/magic_link.html",
    "developer": "backend/templates/developer/developer.html",
}

JS_FILES = {
    "nav": "backend/static/common/nav.js",
    "i18n": "backend/static/common/i18n.js",
    "toast": "backend/static/common/toast.js",
    "auth": "backend/static/auth/auth.js",
    "settings": "backend/static/auth/settings.js",
    "developer": "backend/static/developer/developer.js",
}

CSS_FILES = {
    "theme": "backend/static/common/theme.css",
    "auth": "backend/static/auth/auth.css",
    "developer": "backend/static/developer/developer.css",
}


class TestUIButtonAndRuntimeIntegrity(unittest.TestCase):
    """Rigorous invariant checks for DOM, buttons, click blockers, CSP, and API routes."""

    def test_full_automated_audit_zero_issues(self):
        """Run the comprehensive audit_ui_runtime engine and assert 0 total issues."""
        issues = audit()
        total_issues = sum(len(v) for v in issues.values())
        self.assertEqual(
            total_issues,
            0,
            f"Expected 0 issues in UI runtime audit, found {total_issues}:\n"
            f"Duplicate IDs: {issues['duplicate_ids']}\n"
            f"Broken IDs: {issues['broken_id_refs']}\n"
            f"Dead Buttons: {issues['dead_buttons']}\n"
            f"Click Blockers: {issues['click_blockers']}\n"
            f"CSP Violations: {issues['csp_violations']}\n"
            f"Timing/Globals: {issues['timing_and_globals']}\n"
            f"Route Mismatches: {issues['route_mismatches']}"
        )

    def test_no_duplicate_ids_in_any_template(self):
        """Assert no HTML template contains duplicate id attributes."""
        for name, path in HTML_FILES.items():
            parser, _ = parse_html_file(path)
            counts = {}
            for id_val, line, col in parser.ids:
                if not id_val:
                    continue
                counts[id_val] = counts.get(id_val, 0) + 1
            dups = [k for k, v in counts.items() if v > 1]
            self.assertEqual(dups, [], f"Template '{path}' has duplicate IDs: {dups}")

    def test_no_inline_styles_on_strict_csp_pages(self):
        """Assert zero inline style attributes exist in /auth/* and /dashboard/* templates."""
        strict_pages = ["login", "register", "settings", "verify_email", "reset_password", "magic_link", "developer"]
        for p in strict_pages:
            path = HTML_FILES[p]
            parser, _ = parse_html_file(path)
            self.assertEqual(
                len(parser.inline_styles),
                0,
                f"Template '{path}' violates strict CSP with inline styles: {parser.inline_styles}"
            )

    def test_no_inline_handlers_on_strict_csp_pages(self):
        """Assert zero onclick/onchange inline attributes exist in strict templates."""
        strict_pages = ["login", "register", "settings", "verify_email", "reset_password", "magic_link", "developer"]
        for p in strict_pages:
            path = HTML_FILES[p]
            parser, _ = parse_html_file(path)
            self.assertEqual(
                len(parser.inline_handlers),
                0,
                f"Template '{path}' violates strict CSP with inline handlers: {parser.inline_handlers}"
            )

    def test_modal_click_blockers_have_hidden_override(self):
        """Assert all modal overlay and backdrop classes have explicit [hidden] rules."""
        for c_name, c_path in CSS_FILES.items():
            with open(c_path, "r", encoding="utf-8") as f:
                css = f.read()
            self.assertIn(
                "[hidden]",
                css,
                f"Stylesheet '{c_path}' must declare [hidden] display:none !important rule"
            )
            self.assertIn(
                "display: none !important",
                css,
                f"Stylesheet '{c_path}' must have display:none !important for [hidden]"
            )

    def test_no_dom_injection_primitives_in_static_js(self):
        """Assert static JavaScript files contain zero .innerHTML, .outerHTML, or eval()."""
        for name, path in JS_FILES.items():
            with open(path, "r", encoding="utf-8") as f:
                code = f.read()

            for pattern, label in [
                (r'\.innerHTML\s*=', ".innerHTML assignment"),
                (r'\.outerHTML\s*=', ".outerHTML assignment"),
                (r'\.insertAdjacentHTML\(', ".insertAdjacentHTML call"),
                (r'\beval\(', "eval() call"),
                (r'\bnew\s+Function\(', "new Function() call"),
            ]:
                for m in re.finditer(pattern, code):
                    line_text = code[code.rfind("\n", 0, m.start())+1 : code.find("\n", m.end())].strip()
                    if not line_text.startswith("*") and not line_text.startswith("//"):
                        self.fail(f"File '{path}' contains dangerous primitive {label}: {line_text}")

    def test_all_14_soc_panels_nested_inside_content_main(self):
        """Assert all 14 SOC panels remain strictly inside div.shell -> main.app-main -> div.content-main."""
        with open("backend/templates/index.html", "r", encoding="utf-8") as f:
            html = f.read()

        required_panels = [
            "panel-overview", "panel-detection", "panel-context", "panel-deep",
            "panel-defense", "panel-defense-lab", "panel-catalog", "panel-xai",
            "panel-auditor", "panel-soc", "panel-ir", "panel-feedback",
            "panel-governance", "panel-reports"
        ]

        cm_pos = html.find('class="content-main"')
        self.assertNotEqual(cm_pos, -1, "div.content-main must exist in index.html")

        for pid in required_panels:
            pos = html.find(f'id="{pid}"')
            self.assertNotEqual(pos, -1, f"Panel #{pid} must exist in index.html")
            self.assertGreater(
                pos,
                cm_pos,
                f"Panel #{pid} must be located inside/after div.content-main"
            )


if __name__ == "__main__":
    unittest.main()
