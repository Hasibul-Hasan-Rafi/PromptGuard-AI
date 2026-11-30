with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

target = "GLOBAL SEARCH & COMMAND PALETTE IMPLEMENTATION (Zero innerHTML)"
replacement = "GLOBAL SEARCH & COMMAND PALETTE IMPLEMENTATION (Safe DOM APIs)"

assert target in text, 'target not found'
text = text.replace(target, replacement, 1)

with open('backend/templates/index.html', 'w', encoding='utf-8') as f:
    f.write(text)

print("FIXED: Cleaned comment!")

