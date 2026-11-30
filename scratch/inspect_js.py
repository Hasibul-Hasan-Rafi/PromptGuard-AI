with open('backend/templates/index.html', encoding='utf-8') as f:
    lines = f.readlines()

print(f"Total lines: {len(lines)}")
for i, l in enumerate(lines[4956:], start=4957):
    stripped = l.strip()
    if stripped.startswith('function ') or 'addEventListener' in stripped or 'window.onload' in stripped or 'DOMContentLoaded' in stripped:
        print(f"{i}: {stripped[:100]}")

