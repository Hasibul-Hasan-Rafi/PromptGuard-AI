import re

with open('backend/templates/index.html', encoding='utf-8') as f:
    content = f.read()

# Find all buttons with id
button_matches = re.findall(r'<button[^>]*id=["\']([^"\']+)["\'][^>]*>', content)
print(f"Total buttons found with ID: {len(button_matches)}")
print("Buttons:", button_matches)

# Check which ones have addEventListener in script
script_start = content.find('<script>')
script_content = content[script_start:]

print("\n--- Event listener checks ---")
for bid in button_matches:
    # Check if bid is mentioned in script_content
    pattern = rf'[\'"]{bid}[\'"]'
    found = re.search(pattern, script_content)
    if not found:
        print(f"WARNING: Button id='{bid}' NOT referenced in script!")
    else:
        # Check if addEventListener is attached to it
        has_listener = (f'getElementById("{bid}").addEventListener' in script_content or
                        f'getElementById(\'{bid}\').addEventListener' in script_content or
                        f'"{bid}"' in script_content)
        # Check how it's handled
        # print first occurrence context
        idx = script_content.find(f'"{bid}"')
        if idx == -1:
            idx = script_content.find(f"'{bid}'")
        snippet = script_content[max(0, idx-40):min(len(script_content), idx+80)].replace('\n', ' ')
        # print(f"  {bid}: {snippet}")

