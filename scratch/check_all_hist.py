import os
from pathlib import Path

hist_dir = Path(r"C:\Users\ASUS\AppData\Roaming\Antigravity IDE\User\History\-199c3f35")

for f in hist_dir.iterdir():
    if f.suffix == ".html":
        txt = f.read_text(encoding="utf-8")
        has_score = 'id="safety-gauge-svg-score"' in txt
        has_needle = 'updateSafetyGaugeNeedle' in txt
        has_reset = 'resetNeedleToResting()' in txt
        print(f"{f.name} ({len(txt)} bytes): svg-score={has_score}, updateSafety={has_needle}, resetNeedle={has_reset}")

