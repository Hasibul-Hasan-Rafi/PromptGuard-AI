"""
Generator for updated backend/templates/index.html
"""
from pathlib import Path
import re
from collections import Counter

index_path = Path("backend/templates/index.html")
orig_html = index_path.read_text(encoding="utf-8")

# Let's inspect where sections are
css_end = orig_html.find("</style>")
panel_def_start = orig_html.find('<section class="section-panel"\n          id="panel-defense"')
if panel_def_start == -1:
    panel_def_start = orig_html.find('id="panel-defense"')
    # Find the opening <section before id="panel-defense"
    panel_def_start = orig_html.rfind('<section', 0, panel_def_start)

panel_deep_start = orig_html.find('id="panel-deep"')
panel_deep_start = orig_html.rfind('<section', 0, panel_deep_start)

script_start = orig_html.find("<script>")
script_end = orig_html.rfind("</script>")

print(f"css_end: {css_end}")
print(f"panel_def_start: {panel_def_start}")
print(f"panel_deep_start: {panel_deep_start}")
print(f"script_start: {script_start}")
print(f"script_end: {script_end}")

