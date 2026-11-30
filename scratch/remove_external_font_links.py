from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")

font_tags = '''    <link rel="preconnect" href="https://fonts.googleapis.com">
  <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
  <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&family=Plus+Jakarta+Sans:wght@500;600;700;800&display=swap" rel="stylesheet">\n'''

if font_tags in content:
    content = content.replace(font_tags, "")
    Path("backend/templates/index.html").write_text(content, encoding="utf-8")
    print("Removed external font links to preserve strict local-only invariant.")
else:
    # Try alternate whitespace
    lines = content.splitlines()
    new_lines = [l for l in lines if "fonts.googleapis.com" not in l and "fonts.gstatic.com" not in l]
    Path("backend/templates/index.html").write_text("\n".join(new_lines), encoding="utf-8")
    print("Filtered external font links.")

