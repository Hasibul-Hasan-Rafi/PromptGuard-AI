with open('backend/pipeline/red_team.py', 'r', encoding='utf-8') as f:
    content = f.read()

marker = "\n\n# Phase 6 Expanded Synthetic Red-Team Catalog"
end_marker = "EXPANDED_RED_TEAM_CASES: tuple[RedTeamCase, ...] = AUTHORITATIVE_CASES + PHASE6_ADDITIONAL_CASES"

# Find the exact inserted block
idx = content.find(marker)
end_idx = content.find(end_marker, idx) + len(end_marker)
block = content[idx:end_idx]

print(f"Found block of length {len(block)}")
count = content.count(block)
print(f"Occurrences: {count}")

restored = content.replace(block, "")
print(f"Restored length: {len(restored)}, lines: {len(restored.splitlines())}")

with open('backend/pipeline/red_team.py', 'w', encoding='utf-8') as f:
    f.write(restored)

import py_compile
py_compile.compile('backend/pipeline/red_team.py', doraise=True)
print("Successfully restored and compiled backend/pipeline/red_team.py!")

