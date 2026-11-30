import re

with open("backend/templates/index.html", encoding="utf-8") as f:
    content = f.read()

workspaces = re.findall(r'id=["\'](workspace-[^"\']+)["\']', content)
print("Workspaces found:", workspaces)

# Also check navigation items
navs = re.findall(r'data-workspace=["\']([^"\']+)["\']', content)
print("Navigation targets:", sorted(set(navs)))

