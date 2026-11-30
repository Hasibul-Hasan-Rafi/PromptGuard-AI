from pathlib import Path

lines = Path("backend/templates/index.html").read_text(encoding="utf-8").splitlines()

def find_range(start_pat, end_pat):
    s, e = None, None
    for i, l in enumerate(lines):
        if s is None and start_pat in l:
            s = i
        elif s is not None and end_pat in l:
            e = i
            return s + 1, e + 1
    return (s + 1 if s else None), (e + 1 if e else None)

print("Head:", 1, 20)
print("Tokens root:", find_range(":root {", "/* ───"))
print("Shell CSS:", find_range(".shell {", "/* MAIN CONTENT AREA"))
print("Sidebar HTML:", find_range('id="app-sidebar"', 'class="app-main"'))
print("Overview heading:", find_range('id="panel-overview"', 'class="overview-grid"'))
print("Deep panel:", find_range('id="panel-deep"', 'id="panel-soc"'))
print("SOC heading:", find_range('id="panel-soc"', 'id="activity-chart-card"'))
print("Defense lab:", find_range('id="panel-defense-lab"', 'id="panel-xai"'))
print("updateDeepReport:", find_range("function updateDeepReport", "function updateFindings"))
print("initTheme:", find_range("function initTheme()", "function exportEventsJson"))
print("renderDefenseLabReport:", find_range("function renderDefenseLabReport", "function exportDefenseLabReport"))
print("renderBenchmarkReport:", find_range("function renderBenchmarkReport", "function exportBenchmarkReport"))

