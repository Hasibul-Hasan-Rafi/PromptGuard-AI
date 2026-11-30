"""Unit tests for Master Header Redesign, Global Search & Theme Integration.

Validates:
1. Enterprise topbar structure: left breadcrumbs/title/subtitle, center global search bar/dropdown, right status controls.
2. Search categories, keyboard shortcuts, and zero innerHTML compliance.
3. Metadata and workspace breadcrumb alignment across all 14 workspaces.
4. Unique element IDs and JavaScript syntax validity.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
INDEX_HTML_PATH = PROJECT_ROOT / "backend" / "templates" / "index.html"


class TestHeaderAndGlobalSearch(unittest.TestCase):
    """Test suite verifying enterprise header structure and global search engine."""

    @classmethod
    def setUpClass(cls) -> None:
        if not INDEX_HTML_PATH.exists():
            raise FileNotFoundError(f"Missing {INDEX_HTML_PATH}")
        cls.content = INDEX_HTML_PATH.read_text(encoding="utf-8")

    def test_header_semantic_elements_exist(self) -> None:
        """Topbar contains all required header regions and element IDs."""
        required_ids = [
            "topbar-title",
            "topbar-subtitle",
            "topbar-breadcrumb-group",
            "topbar-breadcrumb-current",
            "global-search-container",
            "global-search-bar",
            "global-search-input",
            "search-clear-btn",
            "search-kbd-shortcut",
            "global-search-dropdown",
            "topbar-pipeline-status",
            "topbar-ir-badge",
            "topbar-ir-count",
            "theme-toggle-btn",
            "theme-icon",
            "theme-text",
            "message",
        ]
        for el_id in required_ids:
            self.assertIn(f'id="{el_id}"', self.content, f"Missing required header element ID: {el_id}")

    def test_header_css_variables_defined(self) -> None:
        """Semantic CSS variables for topbar and search are present in :root and light theme."""
        required_vars = [
            "--topbar-bg",
            "--topbar-border",
            "--search-input-bg",
            "--search-input-border",
            "--search-focus-bg",
            "--dropdown-bg",
            "--dropdown-border",
            "--search-item-hover",
            "--search-item-hover-border",
            "--search-icon-bg",
        ]
        for var_name in required_vars:
            self.assertIn(var_name, self.content, f"Missing CSS variable: {var_name}")

    def test_all_fourteen_workspaces_in_metadata(self) -> None:
        """All 14 workspaces have authoritative metadata for breadcrumbs, titles, and subtitles."""
        expected_panels = [
            "panel-overview",
            "panel-detection",
            "panel-context",
            "panel-deep",
            "panel-defense",
            "panel-defense-lab",
            "panel-catalog",
            "panel-xai",
            "panel-auditor",
            "panel-soc",
            "panel-ir",
            "panel-feedback",
            "panel-governance",
            "panel-reports",
        ]
        self.assertIn("const WORKSPACE_METADATA = {", self.content)
        for panel_id in expected_panels:
            self.assertIn(f'"{panel_id}":', self.content, f"Workspace {panel_id} missing from WORKSPACE_METADATA")

    def test_search_functions_declared(self) -> None:
        """Global search implementation functions exist in inline script."""
        required_fns = [
            "function initGlobalSearch()",
            "function executeGlobalSearch(",
            "function getSearchIndex()",
            "function appendHighlightedText(",
            "function getCategoryIconSvg(",
            "function closeGlobalSearch()",
        ]
        for fn in required_fns:
            self.assertIn(fn, self.content, f"Missing required search function: {fn}")

    def test_zero_inner_html_in_template(self) -> None:
        """Strict requirement: Zero innerHTML or dangerouslySetInnerHTML usages in index.html."""
        # Strip comments before checking
        no_comments = re.sub(r'<!--.*?-->', '', self.content, flags=re.DOTALL)
        no_comments = re.sub(r'/\*.*?\*/', '', no_comments, flags=re.DOTALL)
        no_comments = re.sub(r'//.*$', '', no_comments, flags=re.MULTILINE)

        self.assertNotIn(".innerHTML", no_comments, "Found forbidden .innerHTML usage in template code!")
        self.assertNotIn("dangerouslySetInnerHTML", no_comments, "Found dangerouslySetInnerHTML in template code!")

    def test_unique_element_ids_strictly_enforced(self) -> None:
        """All element IDs throughout backend/templates/index.html must be completely unique."""
        all_ids = re.findall(r'\bid=["\']([^"\']+)["\']', self.content)
        counts = Counter(all_ids)
        duplicates = {k: v for k, v in counts.items() if v > 1}
        self.assertEqual(len(duplicates), 0, f"Found duplicate element IDs: {duplicates}")

    def test_javascript_syntax_valid(self) -> None:
        """Validate that inline JavaScript inside index.html evaluates without syntax errors."""
        start = self.content.find("<script>")
        end = self.content.rfind("</script>")
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        js_code = self.content[start + 8 : end]

        node_bin = shutil.which("node")
        if node_bin:
            node_script = "const fs = require('fs'); const vm = require('vm'); const code = fs.readFileSync(0, 'utf8'); new vm.Script(code); console.log('OK');"
            res = subprocess.run(
                [node_bin, "-e", node_script],
                input=js_code,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            self.assertEqual(res.returncode, 0, f"Node.js JS parse error: {res.stderr}")
            self.assertIn("OK", res.stdout)


if __name__ == "__main__":
    unittest.main()

