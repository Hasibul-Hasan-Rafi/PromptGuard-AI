with open("tests/test_gap03_incident_response.py", "r", encoding="utf-8") as f:
    text = f.read()

idx = text.find("def test_web_py_enqueue_and_transition")
if idx != -1:
    print(text[idx:idx+1500])

