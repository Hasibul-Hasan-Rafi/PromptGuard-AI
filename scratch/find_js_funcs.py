with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    text = f.read()

import re
matches = list(re.finditer(r'function init(?:Soc|Ir|Quarantine)', text))
for m in matches:
    print(m.group(0), "at index", m.start())

# Let's search for loadThreatEvents or loadIrQueue
matches2 = list(re.finditer(r'function (?:loadThreat|loadIr|refreshIr)', text))
for m in matches2:
    print(m.group(0), "at index", m.start())

