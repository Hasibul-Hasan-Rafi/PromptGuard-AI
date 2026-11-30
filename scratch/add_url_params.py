with open('backend/templates/index.html', 'r', encoding='utf-8') as f:
    text = f.read()

target = """    if (window.location.hash) {
      const hashId = window.location.hash.replace("#", "");
      if (document.getElementById(hashId)) {
        switchToPanel(hashId);
      }
    }"""

replacement = """    if (window.location.hash) {
      const hashId = window.location.hash.replace("#", "");
      if (document.getElementById(hashId)) {
        switchToPanel(hashId);
      }
    }

    const urlParams = new URLSearchParams(window.location.search);
    if (urlParams.has("theme")) {
      applyTheme(urlParams.get("theme"));
    }
    if (urlParams.has("panel")) {
      const p = urlParams.get("panel");
      if (document.getElementById(p)) switchToPanel(p);
    }
    if (urlParams.has("search")) {
      const sVal = urlParams.get("search");
      const sInp = document.getElementById("global-search-input");
      if (sInp) sInp.value = sVal;
      setTimeout(function () {
        if (typeof executeGlobalSearch === "function") executeGlobalSearch(sVal);
      }, 150);
    } else if (urlParams.has("search_open")) {
      setTimeout(function () {
        if (typeof executeGlobalSearch === "function") executeGlobalSearch("");
      }, 150);
    }"""

assert target in text, 'target not found'
text = text.replace(target, replacement, 1)
with open('backend/templates/index.html', 'w', encoding='utf-8') as f:
    f.write(text)
print('SUCCESS')

