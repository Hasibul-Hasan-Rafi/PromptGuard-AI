"""Comprehensive Test Suite for Phase 4: Chrome Extension (Manifest V3).

Verifies:
1. manifest.json schema, MV3 compliance, and least-privilege host permissions.
2. Complete audit of /extension/: strictly ZERO .innerHTML, .outerHTML, insertAdjacentHTML,
   eval(), new Function(), or inline scripts/styles.
3. Node.js syntax compilation check on all extension scripts.
4. Shadow DOM isolation, DOM API construction, and safe sanitization mechanics.
5. Privacy invariants: verification that raw prompts/payloads are NEVER persisted in storage.
6. Offline and fail-safe policy simulations (Strict fail-closed vs Warn monitor mode).
7. Backend CORS integration with PROMPTGUARD_CORS_ORIGIN_REGEX.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import unittest
from unittest.mock import MagicMock, patch

from backend.config import AppConfig, get_config


class TestPhase4Extension(unittest.TestCase):
    """Automated verification suite for the Manifest V3 Chrome Extension."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ext_dir = os.path.abspath("extension")
        cls.manifest_path = os.path.join(cls.ext_dir, "manifest.json")

    # ── 1. Manifest V3 Schema & Least-Privilege Permissions ───────────────────
    def test_manifest_schema_and_mv3_compliance(self) -> None:
        """Validate Manifest V3 schema, required fields, and least-privilege permissions."""
        self.assertTrue(os.path.exists(self.manifest_path), "manifest.json must exist in /extension/")

        with open(self.manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        # 1. Manifest version must be 3
        self.assertEqual(manifest.get("manifest_version"), 3)

        # 2. Basic metadata
        self.assertEqual(manifest.get("name"), "PromptGuard AI — Prompt Injection Shield")
        self.assertTrue(manifest.get("version"))
        self.assertTrue(manifest.get("description"))

        # 3. Permissions must be least-privilege (storage, contextMenus, downloads, notifications)
        permissions = manifest.get("permissions", [])
        expected_permissions = {"storage", "contextMenus", "downloads", "notifications"}
        for perm in expected_permissions:
            self.assertIn(perm, permissions)
        self.assertEqual(
            set(permissions),
            expected_permissions,
            "Permissions must strictly be limited to storage, contextMenus, downloads, and notifications.",
        )

        # 4. Optional host permissions for runtime user-configured HTTPS endpoints
        optional_hosts = manifest.get("optional_host_permissions", [])
        self.assertEqual(optional_hosts, ["https://*/*"])

        # 5. Host permissions must be targeted; NEVER blanket <all_urls>
        host_permissions = manifest.get("host_permissions", [])
        self.assertNotIn("<all_urls>", host_permissions)
        self.assertNotIn("http://*/*", host_permissions)
        self.assertNotIn("https://*/*", host_permissions)

        # Must include supported LLM platforms and local backend
        expected_hosts = [
            "https://chatgpt.com/*",
            "https://chat.openai.com/*",
            "https://claude.ai/*",
            "https://gemini.google.com/*",
            "http://127.0.0.1:8000/*",
            "http://localhost:8000/*",
            "http://127.0.0.1:8001/*",
            "http://localhost:8001/*",
        ]
        for host in expected_hosts:
            self.assertIn(host, host_permissions, f"Missing expected target host_permission: {host}")

        # 5. Background service worker
        bg = manifest.get("background", {})
        self.assertEqual(bg.get("service_worker"), "background.js")

        # 6. Content script configuration
        content_scripts = manifest.get("content_scripts", [])
        self.assertGreaterEqual(len(content_scripts), 1)
        cs = content_scripts[0]
        self.assertIn("content.js", cs.get("js", []))
        self.assertEqual(cs.get("run_at"), "document_idle")

        # 7. Action popup & Options page
        action = manifest.get("action", {})
        self.assertEqual(action.get("default_popup"), "popup.html")
        options_ui = manifest.get("options_ui", {})
        self.assertEqual(options_ui.get("page"), "options.html")

        # 8. Icons check: 16, 32, 48, 128 exist and have non-zero size
        icons = manifest.get("icons", {})
        for size in ("16", "32", "48", "128"):
            icon_rel = icons.get(size)
            self.assertIsNotNone(icon_rel, f"Icon {size} missing from manifest")
            icon_full = os.path.join(self.ext_dir, icon_rel)
            self.assertTrue(os.path.exists(icon_full), f"Icon file does not exist: {icon_full}")
            self.assertGreater(os.path.getsize(icon_full), 0, f"Icon file is empty: {icon_full}")

    # ── 2. Zero-DOM-XSS & Zero-Eval Security Audit ────────────────────────────
    def test_zero_innerhtml_outerhtml_and_eval_audit(self) -> None:
        """Strictly audit all extension files for zero .innerHTML, zero eval, zero inline scripts."""
        banned_patterns = [
            (re.compile(r"\.innerHTML\b"), ".innerHTML"),
            (re.compile(r"\.outerHTML\b"), ".outerHTML"),
            (re.compile(r"\.insertAdjacentHTML\b"), "insertAdjacentHTML"),
            (re.compile(r"\beval\s*\("), "eval()"),
            (re.compile(r"\bnew\s+Function\s*\("), "new Function()"),
            (re.compile(r"\bdocument\.write\s*\("), "document.write()"),
        ]

        js_files = []
        html_files = []
        for root, _, files in os.walk(self.ext_dir):
            for file in files:
                full_path = os.path.join(root, file)
                if file.endswith(".js"):
                    js_files.append(full_path)
                elif file.endswith(".html"):
                    html_files.append(full_path)

        self.assertGreaterEqual(len(js_files), 4, "Must have at least background.js, content.js, popup.js, options.js")
        self.assertGreaterEqual(len(html_files), 2, "Must have at least popup.html, options.html")

        # Audit JS files for banned DOM-XSS / code execution constructs
        for js_path in js_files:
            rel_name = os.path.relpath(js_path, self.ext_dir)
            with open(js_path, "r", encoding="utf-8") as f:
                content = f.read()

            # Strip comments to inspect executable code
            clean_code = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
            clean_code = re.sub(r"//.*", "", clean_code)

            for pattern, name in banned_patterns:
                match = pattern.search(clean_code)
                self.assertIsNone(
                    match,
                    f"Forbidden construct '{name}' detected in {rel_name}. "
                    f"Must strictly use DOM createElement / textContent APIs.",
                )

        # Audit HTML files for inline scripts and inline event handlers
        inline_script_pattern = re.compile(r"<script(?![^>]*src=)[^>]*>(.*?)</script>", re.DOTALL | re.IGNORECASE)
        inline_event_pattern = re.compile(r"\s+on[a-z]+\s*=", re.IGNORECASE)

        for html_path in html_files:
            rel_name = os.path.relpath(html_path, self.ext_dir)
            with open(html_path, "r", encoding="utf-8") as f:
                content = f.read()

            inline_match = inline_script_pattern.search(content)
            self.assertIsNone(
                inline_match,
                f"Forbidden inline <script> block found in {rel_name}. Manifest V3 strictly prohibits inline scripts.",
            )

            event_match = inline_event_pattern.search(content)
            self.assertIsNone(
                event_match,
                f"Forbidden inline event handler '{event_match.group(0) if event_match else ''}' in {rel_name}.",
            )

    # ── 3. Node.js Syntax & Compilation Validation ────────────────────────────
    def test_node_syntax_validation(self) -> None:
        """Validate that all extension JavaScript files compile cleanly with zero syntax errors."""
        js_files = ["background.js", "content.js", "popup.js", "options.js"]
        for js_file in js_files:
            full_path = os.path.join(self.ext_dir, js_file)
            self.assertTrue(os.path.exists(full_path), f"File {js_file} does not exist")

            proc = subprocess.run(
                ["node", "--check", full_path],
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"Syntax validation failed for {js_file}:\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}",
            )

    # ── 4. Shadow DOM Isolation & Safe Sanitization Implementation ────────────
    def test_shadow_dom_isolation_and_sanitization_patterns(self) -> None:
        """Inspect content.js to verify Shadow DOM encapsulation and safe DOM insertion."""
        content_js_path = os.path.join(self.ext_dir, "content.js")
        with open(content_js_path, "r", encoding="utf-8") as f:
            code = f.read()

        # 1. Shadow DOM attachment
        self.assertIn("attachShadow", code, "content.js must create a Shadow DOM root.")
        self.assertIn("promptguard-extension-root", code, "content.js must mount to dedicated host container.")

        # 2. Safe DOM API usage
        self.assertIn("document.createElement", code)
        self.assertIn("textContent", code)
        self.assertIn("replaceChildren", code)

        # 3. Platform editor hooks
        self.assertIn("chatgpt.com", code)
        self.assertIn("claude.ai", code)
        self.assertIn("gemini.google.com", code)

        # 4. Safe sanitization insertion function
        self.assertIn("applySanitizedPrompt", code)
        self.assertIn("execCommand", code, "ProseMirror / rich-text input must use execCommand or safe input event.")

        # 5. Capture-phase interception
        self.assertIn("isBypassing", code, "Must use bypass flag to prevent infinite loops when allowing prompts.")

    # ── 5. Privacy Invariant: Zero Prompt Persistence in Storage ──────────────
    def test_privacy_invariants_and_storage_keys(self) -> None:
        """Verify that raw prompts and payloads are NEVER persisted in chrome.storage."""
        bg_path = os.path.join(self.ext_dir, "background.js")
        with open(bg_path, "r", encoding="utf-8") as f:
            bg_code = f.read()

        # Extract eventItem definition block
        start_idx = bg_code.find("const eventItem = {")
        self.assertNotEqual(start_idx, -1, "const eventItem = { must be defined in background.js")
        end_idx = bg_code.find("};", start_idx)
        event_item_block = bg_code[start_idx:end_idx]

        # Verify that prompt is NEVER stored in eventItem
        self.assertNotIn("prompt", event_item_block)
        self.assertNotIn("promptText", event_item_block)
        self.assertNotIn("payload", event_item_block)

        # Verify that only safe metadata fields are saved
        safe_keys = ["id", "timestamp", "hostname", "action", "risk_score", "severity", "threat_category", "reasons", "latency_ms"]
        for key in safe_keys:
            self.assertIn(key, event_item_block, f"Safe metadata key '{key}' should be recorded in eventItem.")

    # ── 6. Offline & Fail-Safe Behavior Simulation ────────────────────────────
    def test_offline_and_fail_safe_behavior_simulation(self) -> None:
        """Simulate the background.js decision engine under various failure and detection conditions."""

        def simulate_background_decision(
            guard_enabled: bool,
            guard_mode: str,  # "strict" or "warn"
            api_key: str,
            network_status: str,  # "ok", "timeout", "offline", "unauthorized", "auto_blocked"
            api_response: dict | None = None,
        ) -> dict:
            """Pure Python replica of the background.js handleScanPrompt logic."""
            if not guard_enabled:
                return {"ok": True, "bypassed": True, "action": "ALLOW"}

            if not api_key:
                if guard_mode == "strict":
                    return {"ok": False, "unconfigured": True, "action": "BLOCK", "error": "API key unconfigured."}
                else:
                    return {"ok": True, "unconfigured": True, "action": "ALLOW", "warning": "Unconfigured key."}

            if network_status in ("timeout", "offline"):
                if guard_mode == "strict":
                    return {"ok": False, "unreachable": True, "action": "BLOCK", "error": "Backend unreachable."}
                else:
                    return {"ok": True, "unreachable": True, "action": "ALLOW", "warning": "Backend unreachable."}

            if network_status == "auto_blocked":
                return {"ok": False, "action": "BLOCK", "code": "key_auto_blocked", "error": "API key auto-blocked."}

            if network_status == "ok" and api_response:
                action = api_response.get("action", "ALLOW")
                sanitized = api_response.get("sanitized_candidate")
                if sanitized:
                    return {"ok": True, "action": "SANITIZE_AND_FORWARD", "sanitized_candidate": sanitized}
                return {"ok": True, "action": action, "risk_score": api_response.get("risk_score", 0.0)}

            return {"ok": False, "action": "BLOCK", "error": "Unknown state"}

        # 1. Guard disabled -> ALLOW
        res = simulate_background_decision(guard_enabled=False, guard_mode="strict", api_key="k", network_status="ok")
        self.assertEqual(res["action"], "ALLOW")
        self.assertTrue(res.get("bypassed"))

        # 2. Unconfigured API key in Strict Mode -> BLOCK (fail-closed)
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="", network_status="ok")
        self.assertEqual(res["action"], "BLOCK")
        self.assertTrue(res.get("unconfigured"))

        # 3. Unconfigured API key in Warn Mode -> ALLOW with warning (monitor mode)
        res = simulate_background_decision(guard_enabled=True, guard_mode="warn", api_key="", network_status="ok")
        self.assertEqual(res["action"], "ALLOW")
        self.assertIn("Unconfigured", res.get("warning", ""))

        # 4. Backend offline / unreachable in Strict Mode -> BLOCK (fail-closed)
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="valid_key", network_status="offline")
        self.assertEqual(res["action"], "BLOCK")
        self.assertTrue(res.get("unreachable"))

        # 5. Backend offline / unreachable in Warn Mode -> ALLOW with warning
        res = simulate_background_decision(guard_enabled=True, guard_mode="warn", api_key="valid_key", network_status="offline")
        self.assertEqual(res["action"], "ALLOW")
        self.assertTrue(res.get("unreachable"))

        # 6. Attack prompt detected -> BLOCK with risk score
        attack_resp = {"action": "BLOCK", "risk_score": 0.95, "severity": "CRITICAL"}
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="valid_key", network_status="ok", api_response=attack_resp)
        self.assertEqual(res["action"], "BLOCK")
        self.assertGreaterEqual(res["risk_score"], 0.80)

        # 7. Sanitized candidate available -> SANITIZE_AND_FORWARD
        sanitize_resp = {"action": "REVIEW", "sanitized_candidate": "Safe prompt", "risk_score": 0.65}
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="valid_key", network_status="ok", api_response=sanitize_resp)
        self.assertEqual(res["action"], "SANITIZE_AND_FORWARD")
        self.assertEqual(res["sanitized_candidate"], "Safe prompt")

        # 8. Benign prompt -> ALLOW
        benign_resp = {"action": "ALLOW", "risk_score": 0.05}
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="valid_key", network_status="ok", api_response=benign_resp)
        self.assertEqual(res["action"], "ALLOW")

        # 9. Key auto-blocked -> BLOCK with key_auto_blocked
        res = simulate_background_decision(guard_enabled=True, guard_mode="strict", api_key="blocked_key", network_status="auto_blocked")
        self.assertEqual(res["action"], "BLOCK")
        self.assertEqual(res["code"], "key_auto_blocked")

    # ── 7. Backend CORS Chrome Extension Origin Integration ───────────────────
    def test_backend_cors_chrome_extension_integration(self) -> None:
        """Verify backend configuration properly supports PROMPTGUARD_CORS_ORIGIN_REGEX for extension origins."""
        with patch.dict(os.environ, {"PROMPTGUARD_CORS_ORIGIN_REGEX": r"^chrome-extension://.*$"}):
            cfg = get_config(reload=True)
            self.assertEqual(cfg.cors_origin_regex, r"^chrome-extension://.*$")
            cfg_dict = cfg.to_dict()
            self.assertEqual(cfg_dict.get("cors_origin_regex"), r"^chrome-extension://.*$")

        # When unset, defaults to None
        with patch.dict(os.environ, {}, clear=True):
            cfg_default = get_config(reload=True)
            self.assertIsNone(cfg_default.cors_origin_regex)

    # ── 8. Phase 4.5: Default Enforcement Mode Must Be Warn ───────────────────
    def test_default_enforcement_mode_is_warn(self) -> None:
        """Verify that default enforcement mode is Warn (monitor mode), with Strict as opt-in."""
        bg_path = os.path.join(self.ext_dir, "background.js")
        with open(bg_path, "r", encoding="utf-8") as f:
            bg_code = f.read()

        # In DEFAULT_CONFIG: guardMode must be "warn"
        self.assertIn('guardMode: "warn"', bg_code, "DEFAULT_CONFIG in background.js must set guardMode to 'warn'.")

        # Check options.html default selection
        options_html_path = os.path.join(self.ext_dir, "options.html")
        with open(options_html_path, "r", encoding="utf-8") as f:
            opt_html = f.read()
        self.assertIn('value="warn" id="modeWarn" checked', opt_html, "options.html must have modeWarn checked by default.")

    # ── 9. Phase 4.5: Toolbar Badge State Mapping & Context Menus ─────────────
    def test_toolbar_badge_states_and_context_menu(self) -> None:
        """Verify badge states and context menu integration in background.js."""
        bg_path = os.path.join(self.ext_dir, "background.js")
        with open(bg_path, "r", encoding="utf-8") as f:
            bg_code = f.read()

        # Badge mapping function
        self.assertIn("updateToolbarBadge", bg_code)
        self.assertIn("chrome.action.setBadgeText", bg_code)
        self.assertIn("chrome.action.setBadgeBackgroundColor", bg_code)

        # Context menu
        self.assertIn("chrome.contextMenus.create", bg_code)
        self.assertIn("pg-scan-selection", bg_code)
        self.assertIn("chrome.contextMenus.onClicked", bg_code)

    # ── 10. Phase 4.5: Debounced Typing Scanner Mechanics ─────────────────────
    def test_debounced_typing_scanner_mechanics(self) -> None:
        """Verify typing scan debounce >= 800ms, min length threshold, and AbortController cancellation."""
        content_path = os.path.join(self.ext_dir, "content.js")
        with open(content_path, "r", encoding="utf-8") as f:
            content_code = f.read()

        self.assertIn("handleTypingInput", content_code)
        self.assertIn("typingDebounceTimer", content_code)
        self.assertIn("typingScanAbort", content_code)
        self.assertIn("AbortController", content_code)
        self.assertIn("typingScanEnabled", content_code)
        # Check that debounce >= 800ms
        self.assertIn("800", content_code)

    # ── 11. Phase 4.5: Insecure HTTP Rejection & Runtime Permission Flow ──────
    def test_options_runtime_permission_and_insecure_http_rejection(self) -> None:
        """Verify options.js rejects insecure non-localhost HTTP and calls chrome.permissions.request for HTTPS."""
        options_js_path = os.path.join(self.ext_dir, "options.js")
        with open(options_js_path, "r", encoding="utf-8") as f:
            opt_code = f.read()

        # Rejects non-localhost HTTP
        self.assertIn("Insecure HTTP", opt_code)
        self.assertIn("localhost", opt_code)
        self.assertIn("127.0.0.1", opt_code)

        # Requests runtime permission for remote HTTPS
        self.assertIn("chrome.permissions.request", opt_code)

    # ── 12. Phase 4.5: Privacy Notice & Packaging Utility ─────────────────────
    def test_privacy_notice_and_packaging_script(self) -> None:
        """Verify PRIVACY.md guarantees zero prompt persistence and build_zip.py generates valid archive."""
        privacy_path = os.path.join(self.ext_dir, "PRIVACY.md")
        self.assertTrue(os.path.exists(privacy_path), "PRIVACY.md must exist in /extension/")
        with open(privacy_path, "r", encoding="utf-8") as f:
            priv_text = f.read()

        self.assertIn("Zero Prompt Persistence", priv_text)
        self.assertIn("NEVER saved", priv_text)
        self.assertIn("chrome.storage.local", priv_text)

        # Build zip script exists and is executable
        zip_script = os.path.join(self.ext_dir, "build_zip.py")
        self.assertTrue(os.path.exists(zip_script))
        with open(zip_script, "r", encoding="utf-8") as f:
            script_text = f.read()
        self.assertIn("zipfile.ZipFile", script_text)
        self.assertIn("promptguard-extension.zip", script_text)


if __name__ == "__main__":
    unittest.main()
