from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p = content.find('aria-controls')
p_script = content.find('<script>')
p_tab = content.find('aria-controls', p_script)
print("p_tab in script:", p_tab)
if p_tab != -1:
    print(content[p_tab-50:p_tab+300])

