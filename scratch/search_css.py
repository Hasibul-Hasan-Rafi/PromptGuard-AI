from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
css_end = content.find("</style>")
css = content[:css_end]

for term in ["threat-gauge-needle-group", "safety-gauge-needle-group", "threat-gauge-svg", "safety-gauge-svg"]:
    pos = css.find(term)
    print(f"Term '{term}' in CSS: {pos}")
    if pos != -1:
        print(css[pos - 50:pos + 250])

