with open("backend/templates/index.html", "r", encoding="utf-8") as f:
    content = f.read()

target = """      var qualLevel = "benign";
      if (payload.evidence && payload.evidence.defense && payload.evidence.defense.original_risk_level) {
        qualLevel = String(payload.evidence.defense.original_risk_level).toLowerCase();
      } else if (payload.evidence && payload.evidence.explanation && payload.evidence.explanation.risk_level) {
        qualLevel = String(payload.evidence.explanation.risk_level).toLowerCase();
      } else if (payload.risk_level) {
        qualLevel = String(payload.risk_level).toLowerCase();
      }

      var outcome = payload.outcome || (payload.evidence && payload.evidence.outcome) || "CLEARED";"""

replacement = """      var outcome = payload.outcome || (payload.evidence && payload.evidence.outcome) || "CLEARED";

      var qualLevel = outcome === "DETECTED" ? "critical" : "benign";
      if (payload.evidence && payload.evidence.defense && payload.evidence.defense.original_risk_level) {
        qualLevel = String(payload.evidence.defense.original_risk_level).toLowerCase();
      } else if (payload.evidence && payload.evidence.explanation && payload.evidence.explanation.risk_level) {
        qualLevel = String(payload.evidence.explanation.risk_level).toLowerCase();
      } else if (payload.risk_level) {
        qualLevel = String(payload.risk_level).toLowerCase();
      }"""

norm_content = content.replace("\r\n", "\n")
norm_target = target.replace("\r\n", "\n")
norm_replacement = replacement.replace("\r\n", "\n")

if norm_target in norm_content:
    new_norm = norm_content.replace(norm_target, norm_replacement)
    final_content = new_norm.replace("\n", "\r\n") if "\r\n" in content else new_norm
    with open("backend/templates/index.html", "w", encoding="utf-8") as f:
        f.write(final_content)
    print("SUCCESS: Updated qualitative level default in threat gauge!")
else:
    print("ERROR: Target not found.")

