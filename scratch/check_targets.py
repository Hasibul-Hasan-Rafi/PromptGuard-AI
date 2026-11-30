import sys

# Let's inspect the exact lines to replace in backend/templates/index.html

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Check sidebar target
sidebar_target = """    <nav class="sidebar" aria-label="Main navigation">"""
print("Found sidebar_target:", sidebar_target in content)

# 2. Check CSS sidebar target
css_sidebar_target = """.shell {
      display: grid;
      grid-template-columns: 232px minmax(0, 1fr);"""
print("Found css_sidebar_target:", css_sidebar_target in content)

# 3. Check theme button target
theme_btn_target = """          <button class="theme-toggle-btn" id="theme-toggle-btn" type="button" aria-label="Toggle Light/Dark Theme" title="Switch Theme">"""
print("Found theme_btn_target:", theme_btn_target in content)

# 4. Check initTheme target
theme_js_target = """    /* ── GAP-04: Theme Toggle Engine ─────────────────────────────────────── */
    function initTheme() {"""
print("Found theme_js_target:", theme_js_target in content)

