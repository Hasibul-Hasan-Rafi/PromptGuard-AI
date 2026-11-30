with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    text = f.read()

import re

# Find all panels
panels = re.findall(r'<section[^>]*id=["\'](panel-[^"\']+)["\'][^>]*>', text)
print("Panels found in index.html:", panels)

for p in panels:
    idx = text.find(f'id="{p}"')
    end_idx = text.find('</section>', idx)
    panel_html = text[idx:end_idx] if end_idx != -1 else text[idx:idx+2000]
    print(f"\n--- {p} (length: {len(panel_html)}) ---")
    # Check for inputs, buttons, tables, svgs
    inputs = len(re.findall(r'<(?:input|textarea|select)', panel_html))
    buttons = len(re.findall(r'<button', panel_html))
    tables = len(re.findall(r'<table', panel_html))
    svgs = len(re.findall(r'<svg', panel_html))
    empty_states = len(re.findall(r'class="[^"]*empty[^"]*"', panel_html))
    loading_states = len(re.findall(r'class="[^"]*loading[^"]*"', panel_html))
    print(f"  Inputs: {inputs}, Buttons: {buttons}, Tables: {tables}, SVGs: {svgs}")
    print(f"  Empty states: {empty_states}, Loading states: {loading_states}")

