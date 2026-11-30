from pathlib import Path

path = Path("backend/templates/index.html")
content = path.read_text(encoding="utf-8")

target = '<div class="card activity-chart-card" id="deep-activity-chart-card"<div class="card activity-chart-card" id="deep-activity-chart-card" style="margin-top: 1.25rem;">'
replacement = '<div class="card activity-chart-card" id="deep-activity-chart-card" style="margin-top: 1.25rem;">'

if target in content:
    content = content.replace(target, replacement)
    path.write_text(content, encoding="utf-8")
    print("Fixed duplicate deep-activity-chart-card successfully.")
else:
    print("Target not found directly, searching line by line...")
    lines = content.splitlines()
    for i, l in enumerate(lines):
        if 'id="deep-activity-chart-card"' in l and l.count('id="deep-activity-chart-card"') > 1:
            print(f"Line {i+1}: {l}")
            lines[i] = replacement
            path.write_text("\n".join(lines), encoding="utf-8")
            print("Fixed on line", i+1)
            break

