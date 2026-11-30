from pathlib import Path

jv_path = Path(r"C:\Users\ASUS\AppData\Roaming\Antigravity IDE\User\History\-199c3f35\Jv61.html")
jv_content = jv_path.read_text(encoding="utf-8")

cur_path = Path("backend/templates/index.html")
cur_content = cur_path.read_text(encoding="utf-8")

checks = [
    'Active defense policies (BLOCK, SANITIZE_AND_FORWARD, MONITOR_ONLY)',
    'distinguish between ENFORCED, SIMULATED, FAILED, and NOT_APPLICABLE',
    'External prompt forwarding remains strictly prohibited',
    'id="security-posture-card"',
    'id="safety-gauge-svg-score"',
    'id="threat-gauge-needle-group"',
    'id="safety-gauge-needle-group"',
    'id="event-detail-modal"',
    'overflow: hidden;'
]

print("=== JV61 ===")
for c in checks:
    print(c, ":", c in jv_content)

print("\n=== CURRENT index.html ===")
for c in checks:
    print(c, ":", c in cur_content)

