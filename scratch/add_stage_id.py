from pathlib import Path

path = Path("backend/templates/index.html")
content = path.read_text(encoding="utf-8")
old_str = '<span class="flow-step-name">Defense Execution</span>'
new_str = '<span class="flow-step-name" id="stage-blocking-sanitization">Defense Execution</span>'
assert old_str in content, "old_str not found"
content = content.replace(old_str, new_str, 1)
path.write_text(content, encoding="utf-8")
print('Updated flow-step-7 with id="stage-blocking-sanitization"')

