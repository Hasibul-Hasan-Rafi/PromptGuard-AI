with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    text = f.read()

idx1 = text.find('id="panel-detection"')
idx2 = text.find('id="panel-defense"')
print("Length of panel-detection (between panel-detection and panel-defense):", idx2 - idx1)

