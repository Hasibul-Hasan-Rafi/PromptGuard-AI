with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

target = """    function initLiveSocStream() {
      if (typeof window.EventSource === "undefined") {
        return;
      }"""

replacement = """    function initLiveSocStream() {
      if (typeof window.EventSource === "undefined" || window.location.search.includes("no_sse=1")) {
        return;
      }"""

assert target in text, 'target not found'
text = text.replace(target, replacement, 1)
with open('backend/templates/index.html', 'w', encoding='utf-8') as f:
    f.write(text)
print('SUCCESS')

