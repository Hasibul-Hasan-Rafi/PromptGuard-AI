import os, json

log_dir = r'C:\Users\ASUS\.gemini\antigravity\brain\f451b763-66a1-4ae0-8a77-a34c31eb1e6c\.system_generated\logs'
path = os.path.join(log_dir, 'transcript_full.jsonl')

matches = []

with open(path, 'r', encoding='utf-8') as f:
    for i, line in enumerate(f):
        if 'backend/pipeline/red_team.py' in line or 'backend\\pipeline\\red_team.py' in line:
            try:
                d = json.loads(line)
            except Exception:
                continue
            for tc in d.get('tool_calls', []):
                args = tc.get('args', {})
                for k, v in args.items():
                    if isinstance(v, str) and 'red_team.py' in v:
                        content = args.get('Content', '')
                        if len(content) > 30000 and i < 11700:
                            matches.append((i, len(content), content))

print(f"Total matching versions: {len(matches)}")
for i, l, c in matches:
    print(f"Line {i}: len={l}")

if matches:
    best_i, best_len, best_content = matches[-1]
    print(f"Restoring from line {best_i}...")
    with open('backend/pipeline/red_team.py', 'w', encoding='utf-8') as out:
        out.write(best_content)
    print("Done!")
