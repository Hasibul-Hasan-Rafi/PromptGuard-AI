with open("tests/test_gap03_incident_response.py", "r", encoding="utf-8") as f:
    text = f.read()

import re
test_names = re.findall(r'def test_[a-zA-Z0-9_]+', text)
print(f"Total tests: {len(test_names)}")
for name in test_names:
    print(name)

