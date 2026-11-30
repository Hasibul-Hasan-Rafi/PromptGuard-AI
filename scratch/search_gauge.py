import os

for fname in os.listdir("docs"):
    if fname.endswith(".md"):
        txt = open(os.path.join("docs", fname), encoding="utf-8").read()
        if "updateSafetyGaugeNeedle" in txt:
            print("Found in docs:", fname)

hist_dir = r"C:\Users\ASUS\AppData\Roaming\Antigravity IDE\User\History\-199c3f35"
if os.path.exists(hist_dir):
    for fname in os.listdir(hist_dir):
        if fname.endswith(".html"):
            txt = open(os.path.join(hist_dir, fname), encoding="utf-8").read()
            if "updateSafetyGaugeNeedle" in txt:
                print("Found in history:", fname)

