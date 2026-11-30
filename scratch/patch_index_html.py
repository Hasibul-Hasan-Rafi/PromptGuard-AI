with open("backend/templates/index.html", "rb") as f:
    content = f.read()

target = b"body: JSON.stringify({ prompt: promptText }),"
replacement = b"body: JSON.stringify({ text: promptText, prompt: promptText }),"

if target in content:
    content = content.replace(target, replacement, 1)
    with open("backend/templates/index.html", "wb") as f:
        f.write(content)
    print("index.html patched successfully.")
else:
    print("Target already patched or not found.")

