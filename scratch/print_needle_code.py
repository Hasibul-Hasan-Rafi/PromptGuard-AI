txt = open("docs/gauge_needle_alignment_repair_report.md", encoding="utf-8").read()
idx = txt.find("updateSafetyGaugeNeedle")
if idx != -1:
    print(txt[max(0, idx - 200): min(len(txt), idx + 2000)])

