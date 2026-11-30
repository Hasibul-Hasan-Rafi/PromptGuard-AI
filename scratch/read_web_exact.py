with open("backend/web.py", "r", encoding="utf-8") as f:
    lines = f.readlines()

for i in range(617, 631):
    print(i+1, repr(lines[i]))

