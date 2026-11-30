from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")

old_switch = """      if (panelId === "panel-overview") {
        fetchSecurityPosture();
      }"""

new_switch = """      if (panelId === "panel-overview") {
        fetchSecurityPosture();
      }
      if (panelId === "panel-defense") {
        fetchDefenseOverview();
        fetchDefenseEvents(0, defCurrentLimit);
        renderDefenseActivityChart(defChartRange);
      }"""

assert old_switch in content, "old_switch not found"
content = content.replace(old_switch, new_switch, 1)

old_bottom = "initDefenseCenter();"
new_bottom = """initDefenseCenter();
    if (window.location.hash) {
      const hashId = window.location.hash.replace("#", "");
      if (document.getElementById(hashId)) {
        switchToPanel(hashId);
      }
    }"""

assert old_bottom in content, "old_bottom not found"
content = content.replace(old_bottom, new_bottom, 1)

Path("backend/templates/index.html").write_text(content, encoding="utf-8")
print("Successfully enhanced switchToPanel and hash navigation!")

