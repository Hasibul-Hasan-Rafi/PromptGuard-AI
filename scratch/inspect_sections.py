import re

with open("backend/templates/index.html", encoding="utf-8") as f:
    content = f.read()

# Search for id= containing section or view or workspace
ids = re.findall(r'id=["\']([a-zA-Z0-9_\-]+(?:view|section|panel|workspace|tab)[a-zA-Z0-9_\-]*)["\']', content, re.IGNORECASE)
print("Matching IDs (sample 20):", sorted(set(ids))[:20])

# Search for navigation links or buttons
buttons = re.findall(r'<button[^>]*class=["\'][^"\']*(?:nav|tab)[^"\']*["\'][^>]*>', content)
print("Nav buttons count:", len(buttons))
for b in buttons[:10]:
    print(" ", b[:100])

# Search for SOC and IR in text
sections = re.findall(r'<section[^>]*id=["\']([^"\']+)["\'][^>]*>', content)
print("Section IDs:", sections)

