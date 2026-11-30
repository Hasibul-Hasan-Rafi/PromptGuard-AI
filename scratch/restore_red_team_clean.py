import os, json

log_dir = r'C:\Users\ASUS\.gemini\antigravity\brain\f451b763-66a1-4ae0-8a77-a34c31eb1e6c\.system_generated\logs'
path = os.path.join(log_dir, 'transcript_full.jsonl')

base_content = None
edits = []

with open(path, 'r', encoding='utf-8') as f:
    for i, line in enumerate(f):
        if i == 1237:
            d = json.loads(line)
            for tc in d.get('tool_calls', []):
                args = tc.get('args', {})
                if 'red_team.py' in args.get('Path', ''):
                    base_content = args.get('Content', '')
        elif i in (1283, 1287):
            d = json.loads(line)
            for tc in d.get('tool_calls', []):
                args = tc.get('args', {})
                if 'red_team.py' in args.get('Path', ''):
                    edits.append((i, args.get('Target'), args.get('Replacement')))

print(f"Base content len: {len(base_content) if base_content else 'None'}")
print(f"Edits count: {len(edits)}")

content = base_content
for i, target, repl in edits:
    print(f"Applying edit from line {i}...")
    if target in content:
        content = content.replace(target, repl)
        print("Success")
    else:
        print("Target not found!")

with open('backend/pipeline/red_team.py', 'w', encoding='utf-8') as f:
    f.write(content)

print(f"Successfully wrote {len(content)} bytes to backend/pipeline/red_team.py")

