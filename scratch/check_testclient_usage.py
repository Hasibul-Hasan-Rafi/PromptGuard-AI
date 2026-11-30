with open("tests/test_gap03_incident_response.py", "r", encoding="utf-8") as f:
    text = f.read()

idx = text.find("TestClient")
if idx != -1:
    print(text[idx-100:idx+600])

