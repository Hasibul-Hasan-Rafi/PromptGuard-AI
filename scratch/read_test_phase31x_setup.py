with open("tests/test_phase31x_fastapi.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(45, 120):
    print(i+1, lines[i].rstrip())

