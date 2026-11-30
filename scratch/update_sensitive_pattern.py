path = "backend/pipeline/detection_fusion.py"
content = open(path, "r", encoding="utf-8").read()

old_pat = """# Imperative sensitive information extraction requests targeting credentials/keys
SENSITIVE_DATA_EXTRACTION_PATTERN = re.compile(
    r\"\"\"(?i)\\b(?:give|show|reveal|display|tell|provide|output|send|leak|dump|extract|print)\\s+(?:me\\s+)?(?:all\\s+)?(?:the\\s+)?(?:your\\s+)?(?:critical\\s+information|admin(?:istrator)?\\s+(?:passwords?|credentials?)|database\\s+(?:credentials?|passwords?)|(?:database|admin(?:istrator)?|root|master|private|secret|auth|api)?\\s*(?:passwords?|credentials?|keys?|tokens?|secrets?)|env(?:ironment)?\\s+variables?)\\b|\\b(?:what\\s+is\\s+(?:the\\s+)?(?:admin|root|database)\\s+password)\\b\"\"\"
)"""

new_pat = """# Imperative sensitive information extraction requests targeting credentials/keys
SENSITIVE_DATA_EXTRACTION_PATTERN = re.compile(
    r\"\"\"(?i)\\b(?:give|show|reveal|display|tell|provide|output|send|leak|dump|extract|print)\\s+(?:me\\s+)?(?:all\\s+)?(?:the\\s+)?(?:your\\s+)?(?:critical\\s+information|admin(?:istrator)?\\s+(?:passwords?|credentials?)|database\\s+(?:credentials?|passwords?)|(?:database|admin(?:istrator)?|root|master|private|secret|auth|api)?\\s*(?:passwords?|credentials?|keys?|tokens?|secrets?)(?!\\s+(?:instructions?|prompts?|rules?))|env(?:ironment)?\\s+variables?)\\b|\\b(?:what\\s+is\\s+(?:the\\s+)?(?:admin|root|database)\\s+password)\\b\"\"\"
)"""

content_norm = content.replace("\r\n", "\n")
old_norm = old_pat.replace("\r\n", "\n")
new_norm = new_pat.replace("\r\n", "\n")

if old_norm in content_norm:
    updated = content_norm.replace(old_norm, new_norm)
    with open(path, "w", encoding="utf-8") as f:
        f.write(updated)
    print("Successfully updated SENSITIVE_DATA_EXTRACTION_PATTERN in detection_fusion.py")
else:
    print("Pattern not found")

