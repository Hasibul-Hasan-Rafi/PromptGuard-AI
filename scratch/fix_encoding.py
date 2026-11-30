with open("tests/test_phase34_visualizations.py", "r", encoding="utf-8") as f:
    code = f.read()

target = 'res = subprocess.run(\n                [node_bin, "-e", node_script],\n                input=js_code,\n                capture_output=True,\n                text=True,\n                timeout=10\n            )'
replacement = 'res = subprocess.run(\n                [node_bin, "-e", node_script],\n                input=js_code,\n                capture_output=True,\n                text=True,\n                encoding="utf-8",\n                timeout=10\n            )'

updated = code.replace(target, replacement)
with open("tests/test_phase34_visualizations.py", "w", encoding="utf-8") as f:
    f.write(updated)
print("SUCCESS: Added encoding='utf-8'")

