from pathlib import Path

content = Path("backend/templates/index.html").read_text(encoding="utf-8")
p = content.find('function updateThreatRiskGauge')
with open('scratch/threat_gauge.js', 'w', encoding='utf-8') as f:
    f.write(content[p:p + 4500])
print('Wrote scratch/threat_gauge.js')

