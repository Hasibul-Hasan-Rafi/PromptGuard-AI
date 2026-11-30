from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
print(f"Total length: {len(content)} chars, {len(content.splitlines())} lines")

landmarks = [
    '<style>',
    '</style>',
    'id="panel-overview"',
    'id="panel-detection"',
    'id="panel-defense"',
    'id="panel-deep"',
    'id="panel-soc"',
    'id="panel-feedback"',
    'id="panel-context"',
    'id="panel-auditor"',
    'id="panel-catalog"',
    '<script>',
    '</script>',
    'id="event-detail-modal"',
    'updateSafetyGaugeNeedle',
    'updateThreatRiskGauge',
    'fetchDefenseOverview'
]

for lm in landmarks:
    pos = content.find(lm)
    print(f"{lm}: {pos}")

