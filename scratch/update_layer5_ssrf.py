with open('backend/pipeline/layer5_indirect.py', 'r', encoding='utf-8') as f:
    text = f.read()

text = text.replace(
    'attack_families=("ssrf_forbidden_destination",),',
    'attack_families=("ssrf_forbidden_destination", "ssrf_attempt"),'
)

with open('backend/pipeline/layer5_indirect.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print("Updated layer5_indirect.py SSRF attack_families")

