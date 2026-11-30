with open("tests/test_gap03_incident_response.py", "r", encoding="utf-8") as f:
    text = f.read()

idx = text.find("def _post")
if idx != -1:
    print(text[idx-200:idx+800])

