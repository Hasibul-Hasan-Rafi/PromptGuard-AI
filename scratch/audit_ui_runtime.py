import os
import sys
sys.path.insert(0, ".")
import re
from html.parser import HTMLParser

class HTMLTagCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.ids = []
        self.buttons = []
        self.inline_handlers = []
        self.inline_styles = []
        self.inline_scripts = []
        self.current_tag = None
        self.in_script = False
        self.script_content = []

    def handle_starttag(self, tag, attrs):
        attr_dict = dict(attrs)
        line, col = self.getpos()
        entry = {
            "tag": tag,
            "attrs": attr_dict,
            "line": line,
            "col": col
        }
        self.tags.append(entry)

        if "id" in attr_dict:
            self.ids.append((attr_dict["id"], line, col))

        if tag == "button" or attr_dict.get("role") == "button":
            self.buttons.append(entry)

        for a, v in attrs:
            if a.startswith("on"):
                self.inline_handlers.append((tag, a, v, line))
            if a == "style":
                self.inline_styles.append((tag, v, line))

        if tag == "script":
            self.in_script = True
            self.script_attrs = attr_dict
            self.script_content = []

    def handle_endtag(self, tag):
        if tag == "script":
            self.in_script = False
            content = "".join(self.script_content)
            if not self.script_attrs.get("src") and content.strip():
                self.inline_scripts.append((self.script_attrs, content))

    def handle_data(self, data):
        if self.in_script:
            self.script_content.append(data)


def parse_html_file(filepath):
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        content = f.read()
    parser = HTMLTagCollector()
    parser.feed(content)
    return parser, content


def get_all_registered_routes():
    from backend.fastapi_app import app
    from backend.auth.routes import router as auth_r
    from backend.developer.dev_routes import router as dev_r
    from backend.developer.scan_routes import router as scan_r
    from backend.file_scanner.routes import router as file_r

    routes = set()
    # From app.routes
    for r in app.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if path:
            for m in methods:
                routes.add((m.upper(), path))

    # From auth router with prefix
    prefix = auth_r.prefix or "/api/auth"
    for r in auth_r.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if path:
            full_path = path if path.startswith(prefix) else f"{prefix}{path}"
            for m in methods:
                routes.add((m.upper(), full_path))

    # From dev router with prefix
    prefix = dev_r.prefix or "/api/developer"
    for r in dev_r.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if path:
            full_path = path if path.startswith(prefix) else f"{prefix}{path}"
            for m in methods:
                routes.add((m.upper(), full_path))

    # From scan router
    for r in scan_r.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if path:
            for m in methods:
                routes.add((m.upper(), path))

    # From file scanner router
    prefix = file_r.prefix or "/api/scan/file"
    for r in file_r.routes:
        methods = getattr(r, "methods", None) or set()
        path = getattr(r, "path", None)
        if path:
            full_path = path if path.startswith(prefix) else f"{prefix}{path}"
            for m in methods:
                routes.add((m.upper(), full_path))

    return list(routes)


def audit():
    print("=" * 80)
    print("PROMPTGUARD-AI UI RUNTIME & BUTTON INTEGRITY AUDIT")
    print("=" * 80)

    html_files = {
        "index": "backend/templates/index.html",
        "login": "backend/templates/auth/login.html",
        "register": "backend/templates/auth/register.html",
        "settings": "backend/templates/auth/settings.html",
        "verify_email": "backend/templates/auth/verify_email.html",
        "reset_password": "backend/templates/auth/reset_password.html",
        "magic_link": "backend/templates/auth/magic_link.html",
        "developer": "backend/templates/developer/developer.html",
    }

    js_files = {
        "nav": "backend/static/common/nav.js",
        "i18n": "backend/static/common/i18n.js",
        "toast": "backend/static/common/toast.js",
        "auth": "backend/static/auth/auth.js",
        "settings": "backend/static/auth/settings.js",
        "developer": "backend/static/developer/developer.js",
        "file_scanner": "backend/static/js/file_scanner.js",
    }

    css_files = {
        "theme": "backend/static/common/theme.css",
        "auth": "backend/static/auth/auth.css",
        "developer": "backend/static/developer/developer.css",
        "file_scanner": "backend/static/css/file_scanner.css",
    }

    page_scripts = {
        "index": ["inline_index", "file_scanner"],
        "login": ["nav", "i18n", "toast", "auth"],
        "register": ["nav", "i18n", "toast", "auth"],
        "settings": ["nav", "i18n", "toast", "settings"],
        "verify_email": ["nav", "i18n", "toast", "auth"],
        "reset_password": ["nav", "i18n", "toast", "auth"],
        "magic_link": ["nav", "i18n", "toast", "auth"],
        "developer": ["nav", "i18n", "toast", "developer"],
    }

    js_contents = {}
    for k, p in js_files.items():
        with open(p, "r", encoding="utf-8") as f:
            js_contents[k] = f.read()

    index_parser, index_html = parse_html_file(html_files["index"])
    scripts = [s for s in re.findall(r'<script\b[^>]*>(.*?)</script>', index_html, re.DOTALL) if s.strip()]
    js_contents["inline_index"] = "\n".join(scripts)

    parsed_pages = {}
    for name, path in html_files.items():
        parsed_pages[name] = parse_html_file(path)

    issues = {
        "duplicate_ids": [],
        "broken_id_refs": [],
        "dead_buttons": [],
        "click_blockers": [],
        "csp_violations": [],
        "timing_and_globals": [],
        "route_mismatches": [],
    }

    # ──────────────────────────────────────────────────────────────────────────
    # 1. DUPLICATE HTML IDs
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[1] Checking Duplicate HTML IDs...")
    for name, (parser, html_src) in parsed_pages.items():
        id_counts = {}
        for id_val, line, col in parser.ids:
            if not id_val:
                continue
            if id_val not in id_counts:
                id_counts[id_val] = []
            id_counts[id_val].append(line)
        for id_val, lines in id_counts.items():
            if len(lines) > 1:
                msg = f"{html_files[name]}: ID '{id_val}' duplicated on lines {lines}"
                issues["duplicate_ids"].append(msg)
                print("  [FAIL]", msg)
    if not issues["duplicate_ids"]:
        print("  [PASS] 0 duplicate IDs found across all templates.")

    # ──────────────────────────────────────────────────────────────────────────
    # 2. BROKEN JS -> HTML ID REFERENCES & UNCHECKED NULL RISKS
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[2] Checking Broken JS -> HTML ID References...")
    for page_name, scripts in page_scripts.items():
        parser, html_src = parsed_pages[page_name]
        defined_ids = {id_val for id_val, line, col in parser.ids}

        for s_name in scripts:
            code = js_contents.get(s_name, "")
            # Find getElementById('X')
            for m in re.finditer(r'document\.getElementById\(\s*[\'"`]([^\'"`]+)[\'"`]\s*\)', code):
                target_id = m.group(1)
                if target_id not in defined_ids:
                    end_pos = m.end()
                    tail = code[end_pos:end_pos+30].strip()
                    # If directly chained with .addEventListener or .value without optional chaining ?.
                    if tail.startswith(".") and not tail.startswith("?."):
                        # Check if it's guarded by a preceding if condition
                        line_start = code.rfind("\n", 0, m.start()) + 1
                        preceding = code[max(0, m.start()-150):m.start()]
                        is_guarded = f"if ({target_id})" in preceding or f"if (!{target_id})" in preceding
                        if not is_guarded:
                            msg = f"Page '{page_name}' in '{s_name}': document.getElementById('{target_id}'){tail[:20]} accessed without null check and ID not in HTML!"
                            issues["broken_id_refs"].append(msg)
                            print("  [FAIL]", msg)

    if not issues["broken_id_refs"]:
        print("  [PASS] 0 unguarded broken ID references found.")

    # ──────────────────────────────────────────────────────────────────────────
    # 3. ORPHAN / DEAD BUTTONS
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[3] Checking Orphan / Dead Buttons...")
    for page_name, (parser, html_src) in parsed_pages.items():
        scripts = page_scripts[page_name]
        page_js = "\n".join([js_contents.get(s, "") for s in scripts])

        for btn in parser.buttons:
            b_id = btn["attrs"].get("id", "")
            b_type = btn["attrs"].get("type", "").lower()
            b_class = btn["attrs"].get("class", "")
            line = btn["line"]

            if b_type == "submit":
                continue
            if "onclick" in btn["attrs"]:
                continue

            wired = False
            # Check ID
            if b_id:
                # Direct string or dynamic prefix
                if b_id in page_js or ("-".join(b_id.split("-")[:-1]) in page_js):
                    wired = True

            # Check class delegation
            for c in b_class.split():
                if c in page_js:
                    wired = True
                    break

            # Check role="tab" or role="button" handled by querySelectorAll
            if btn["attrs"].get("role") == "tab" and "[role='tab']" in page_js:
                wired = True
            if "password-toggle-btn" in b_class and ("password-toggle-btn" in page_js or "initPasswordToggles" in page_js):
                wired = True
            if "pro-preset-chip" in b_class and "pro-preset-chip" in page_js:
                wired = True

            if not wired:
                msg = f"{html_files[page_name]}:L{line} Button appears dead/orphan: <{btn['tag']} id='{b_id}' class='{b_class}'>"
                issues["dead_buttons"].append(msg)
                print("  [FAIL]", msg)

    if not issues["dead_buttons"]:
        print("  [PASS] 0 orphan/dead buttons detected across all templates.")

    # ──────────────────────────────────────────────────────────────────────────
    # 4. OVERLAY / MODAL CLICK-BLOCKING CSS BUGS
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[4] Checking Overlay / Modal Click-Blocking CSS...")
    css_sources = dict(css_files)
    m_style = re.findall(r'<style\b[^>]*>(.*?)</style>', index_html, re.DOTALL)
    if m_style:
        css_sources["index_inline_style"] = "\n".join(m_style)

    overlay_classes = [".modal-overlay", ".pg-modal-backdrop", ".pro-modal-overlay", ".detail-overlay", ".threat-modal"]
    for c_name, c_path in css_sources.items():
        if c_name == "index_inline_style":
            css_code = c_path
        else:
            with open(c_path, "r", encoding="utf-8") as f:
                css_code = f.read()

        for ov_cls in overlay_classes:
            if ov_cls in css_code:
                # Must have [hidden] { display: none !important; pointer-events: none !important; }
                has_hidden_override = (
                    f"{ov_cls}[hidden]" in css_code or
                    ("[hidden]" in css_code and "display: none !important" in css_code)
                )
                if not has_hidden_override:
                    msg = f"{c_name}: Overlay class '{ov_cls}' lacks explicit [hidden] display:none !important rule!"
                    issues["click_blockers"].append(msg)
                    print("  [FAIL]", msg)

    if not issues["click_blockers"]:
        print("  [PASS] 0 modal click blocker risks found.")

    # ──────────────────────────────────────────────────────────────────────────
    # 5. STRICT CSP & DOM SAFETY VIOLATIONS
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[5] Checking Strict CSP & DOM Safety Violations (/auth/* & /dashboard/*)...")
    strict_pages = ["login", "register", "settings", "verify_email", "reset_password", "magic_link", "developer"]
    for sp in strict_pages:
        parser, html_src = parsed_pages[sp]
        path = html_files[sp]
        if parser.inline_handlers:
            for tag, a, v, line in parser.inline_handlers:
                msg = f"{path}:L{line} Inline handler '{a}=\"{v}\"' on <{tag}> violates strict CSP!"
                issues["csp_violations"].append(msg)
                print("  [FAIL]", msg)
        if parser.inline_styles:
            for tag, v, line in parser.inline_styles:
                msg = f"{path}:L{line} Inline style '{v}' on <{tag}> violates strict CSP!"
                issues["csp_violations"].append(msg)
                print("  [FAIL]", msg)
        if parser.inline_scripts:
            for attrs, content in parser.inline_scripts:
                msg = f"{path} contains inline <script> block, violating strict CSP!"
                issues["csp_violations"].append(msg)
                print("  [FAIL]", msg)

    # Check JS files for innerHTML / outerHTML / insertAdjacentHTML / eval
    for j_name, j_code in js_contents.items():
        if j_name == "inline_index":
            continue
        dangerous_patterns = [
            (r'\.innerHTML\s*=', ".innerHTML assignment"),
            (r'\.outerHTML\s*=', ".outerHTML assignment"),
            (r'\.insertAdjacentHTML\(', ".insertAdjacentHTML call"),
            (r'\beval\(', "eval() call"),
            (r'\bnew\s+Function\(', "new Function() call"),
        ]
        for pattern, label in dangerous_patterns:
            for m in re.finditer(pattern, j_code):
                line_no = j_code[:m.start()].count("\n") + 1
                line_text = j_code[j_code.rfind("\n", 0, m.start())+1 : j_code.find("\n", m.end())].strip()
                if not line_text.startswith("*") and not line_text.startswith("//"):
                    msg = f"{js_files.get(j_name, j_name)}:L{line_no} Dangerous pattern {label} found: {line_text}"
                    issues["csp_violations"].append(msg)
                    print("  [FAIL]", msg)

    if not issues["csp_violations"]:
        print("  [PASS] 0 CSP or DOM safety violations found.")

    # ──────────────────────────────────────────────────────────────────────────
    # 6. SCRIPT LOAD ORDER, TIMING & GLOBAL COLLISION
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[6] Checking Script Load Order & Global Name Collisions...")
    shared_scripts = ["nav", "i18n", "toast"]
    declared_globals = {}
    for s in shared_scripts:
        code = js_contents[s]
        top_declarations = re.findall(r'^(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=', code, re.MULTILINE)
        top_functions = re.findall(r'^function\s+([a-zA-Z0-9_$]+)\s*\(', code, re.MULTILINE)
        for var in top_declarations + top_functions:
            if var in declared_globals:
                msg = f"Global collision: '{var}' declared in '{declared_globals[var]}' and also in '{s}'!"
                issues["timing_and_globals"].append(msg)
                print("  [FAIL]", msg)
            else:
                declared_globals[var] = s

    for p_script in ["auth", "settings", "developer"]:
        code = js_contents[p_script]
        top_declarations = re.findall(r'^(?:const|let|var)\s+([a-zA-Z0-9_$]+)\s*=', code, re.MULTILINE)
        for var in top_declarations:
            if var in declared_globals:
                msg = f"Global collision: '{var}' declared in '{declared_globals[var]}' and redefined in '{p_script}'!"
                issues["timing_and_globals"].append(msg)
                print("  [FAIL]", msg)

    if not issues["timing_and_globals"]:
        print("  [PASS] 0 global collisions detected.")

    # ──────────────────────────────────────────────────────────────────────────
    # 7. API & CSRF ROUTE MISMATCHES
    # ──────────────────────────────────────────────────────────────────────────
    print("\n[7] Checking API & CSRF Route Mismatches...")
    registered_routes = get_all_registered_routes()
    print(f"  Live registered FastAPI routes loaded: {len(registered_routes)}")

    for s_name, code in js_contents.items():
        # Find fetch(...)
        fetch_matches = re.finditer(r'fetch\(\s*([`\'"])(.*?)\1(\s*,\s*(\{[^}]*\}))?', code)
        for m in fetch_matches:
            url_raw = m.group(2)
            options = m.group(4) or ""

            # Extract base path without query params or template expressions
            url_clean = re.sub(r'\$\{.*?\}', 'placeholder', url_raw).split("?")[0].strip()

            if not url_clean.startswith("/") and not url_clean.startswith("http"):
                continue
            if url_clean.startswith("http://") or url_clean.startswith("https://"):
                m_path = re.search(r'https?://[^/]+(/.*)', url_clean)
                if m_path:
                    url_clean = m_path.group(1).split("?")[0]
                else:
                    continue

            method = "GET"
            m_meth = re.search(r'method\s*:\s*[\'"`]([A-Z]+)[\'"`]', options, re.IGNORECASE)
            if m_meth:
                method = m_meth.group(1).upper()

            # Match against registered routes
            matched = False
            for reg_method, reg_path in registered_routes:
                if reg_method != method:
                    continue
                reg_regex = "^" + re.sub(r'\{[a-zA-Z0-9_]+\}', r'[^/]+', reg_path) + "$"
                # Allow matching with or without trailing slash
                if re.match(reg_regex, url_clean) or re.match(reg_regex, url_clean.rstrip("/")) or re.match(reg_regex, url_clean + "/"):
                    matched = True
                    break

            # Handle dynamic string concatenation like fetch("/api/soc/events/" + id)
            if not matched and url_clean.endswith("/"):
                base_prefix = url_clean.rstrip("/")
                for reg_method, reg_path in registered_routes:
                    if reg_method == method and reg_path.startswith(base_prefix + "/{"):
                        matched = True
                        break

            if not matched:
                msg = f"Script '{s_name}': fetch({method} '{url_raw}') does not match any registered route!"
                issues["route_mismatches"].append(msg)
                print("  [FAIL]", msg)

    if not issues["route_mismatches"]:
        print("  [PASS] 0 API route mismatches found.")

    # ──────────────────────────────────────────────────────────────────────────
    # SUMMARY
    # ──────────────────────────────────────────────────────────────────────────
    print("\n" + "=" * 80)
    print("AUDIT SUMMARY REPORT")
    print("=" * 80)
    total_issues = sum(len(v) for v in issues.values())
    print(f"Total Issues Detected: {total_issues}")
    print(f"  - Duplicate IDs:             {len(issues['duplicate_ids'])}")
    print(f"  - Broken ID References:      {len(issues['broken_id_refs'])}")
    print(f"  - Dead/Orphan Buttons:       {len(issues['dead_buttons'])}")
    print(f"  - Click Blocker CSS Risks:   {len(issues['click_blockers'])}")
    print(f"  - Strict CSP Violations:     {len(issues['csp_violations'])}")
    print(f"  - Timing & Global Conflicts: {len(issues['timing_and_globals'])}")
    print(f"  - API Route Mismatches:      {len(issues['route_mismatches'])}")

    return issues

if __name__ == "__main__":
    issues = audit()
    total = sum(len(v) for v in issues.values())
    if total > 0:
        sys.exit(1)
    else:
        print("\nALL RUNTIME INTEGRITY CHECKS PASSED WITH ZERO ISSUES!")
