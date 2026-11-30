import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

funcs = [
    "function updateRuleMap",
    "function updateOverviewSummary",
    "function updateDefenseFindings",
    "function updateDeepAnalysis",
    "function updateXAIExplanation",
    "function updateThreatRiskGauge"
]

for func in funcs:
    idx = text.find(func)
    if idx != -1:
        print(f"=== {func} at {idx} ===")
        print(text[idx:idx+800])
        print("\n" + "-"*40)

