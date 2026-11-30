txt = open("docs/gauge_needle_alignment_repair_report.md", encoding="utf-8").read()
idx = txt.find("function updateSafetyGaugeNeedle")
if idx == -1:
    idx = txt.find("updateSafetyGaugeNeedle")
while idx != -1:
    print("--- AT", idx)
    print(txt[idx: idx + 800])
    idx = txt.find("updateSafetyGaugeNeedle", idx + 1)

