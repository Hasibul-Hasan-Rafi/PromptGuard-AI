with open("tests/test_gap03_incident_response.py", "r", encoding="utf-8") as f:
    text = f.read()

import re
matches = list(re.finditer(r'TestClient\(', text))
for m in matches:
    print(text[m.start()-50:m.start()+250])
    print('---')

