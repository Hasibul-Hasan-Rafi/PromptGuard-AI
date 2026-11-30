with open("backend/pipeline/layer1_heuristic.py", "rb") as f:
    content = f.read()

target = b'"views_evaluated": [v for v, _ in search_targets],'
replacement = b'"views_evaluated": ["raw"] + [v for v, _ in transformed_views],'

assert target in content, "Target not found"
new_content = content.replace(target, replacement, 1)

with open("backend/pipeline/layer1_heuristic.py", "wb") as f:
    f.write(new_content)
print("layer1_heuristic.py views_evaluated patched successfully.")

