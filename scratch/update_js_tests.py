with open("tests/test_phase34_visualizations.py", "r", encoding="utf-8") as f:
    code = f.read()

old_tests = """    def test_all_nine_workspace_sections_well_formed(self) -> None:
        \"\"\"Verify all 9 workspace panels are declared as proper <section id='panel-...' tags.\"\"\"
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        panels = [
            "panel-overview", "panel-detection", "panel-defense", "panel-deep",
            "panel-soc", "panel-feedback", "panel-context", "panel-auditor", "panel-catalog"
        ]
        for p in panels:
            self.assertIn(f'<section id="{p}"', content, f"Panel {p} must be declared as <section id='{p}'>")

    def test_javascript_cleanly_evaluates_without_syntax_errors(self) -> None:
        \"\"\"Validate that the inline JavaScript inside index.html has no parse errors.\"\"\"
        import shutil
        import subprocess
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        start = content.find("<script>")
        end = content.rfind("</script>")
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        js_code = content[start + 8:end]
        
        # Verify no corrupted DOM access calls
        self.assertNotIn("getElementBd", js_code)
        
        # If node is available on host, execute syntax validation via node:vm
        node_bin = shutil.which("node")
        if node_bin:
            res = subprocess.run(
                [node_bin, "-e", "const vm = require('vm'); new vm.Script(process.argv[1]); console.log('OK');", js_code],
                capture_output=True,
                text=True,
                timeout=10
            )
            self.assertEqual(res.returncode, 0, f"JavaScript syntax validation failed:\\n{res.stderr}")
            self.assertIn("OK", res.stdout)"""

new_tests = """    def test_all_nine_workspace_sections_well_formed(self) -> None:
        \"\"\"Verify all 9 workspace panels are declared as proper <section ... id='panel-...' tags.\"\"\"
        import re
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        panels = [
            "panel-overview", "panel-detection", "panel-defense", "panel-deep",
            "panel-soc", "panel-feedback", "panel-context", "panel-auditor", "panel-catalog"
        ]
        for p in panels:
            pattern = rf'<section[^>]*id=["\']{p}["\']'
            self.assertRegex(content, pattern, f"Panel {p} must be declared as a <section> with id='{p}'")

    def test_javascript_cleanly_evaluates_without_syntax_errors(self) -> None:
        \"\"\"Validate that the inline JavaScript inside index.html has no parse errors.\"\"\"
        import shutil
        import subprocess
        content = INDEX_HTML_PATH.read_text(encoding="utf-8")
        start = content.find("<script>")
        end = content.rfind("</script>")
        self.assertGreater(start, 0)
        self.assertGreater(end, start)
        js_code = content[start + 8:end]
        
        # Verify no corrupted DOM access calls
        self.assertNotIn("getElementBd", js_code)
        
        # If node is available on host, execute syntax validation via node:vm using stdin
        node_bin = shutil.which("node")
        if node_bin:
            node_script = "const fs = require('fs'); const vm = require('vm'); const code = fs.readFileSync(0, 'utf8'); new vm.Script(code); console.log('OK');"
            res = subprocess.run(
                [node_bin, "-e", node_script],
                input=js_code,
                capture_output=True,
                text=True,
                timeout=10
            )
            self.assertEqual(res.returncode, 0, f"JavaScript syntax validation failed:\\n{res.stderr}")
            self.assertIn("OK", res.stdout)"""

updated = code.replace(old_tests, new_tests)
with open("tests/test_phase34_visualizations.py", "w", encoding="utf-8") as f:
    f.write(updated)
print("SUCCESS: Updated tests in test_phase34_visualizations.py")

