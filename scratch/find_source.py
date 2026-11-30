import os, json

log_dir = r'C:\Users\ASUS\.gemini\antigravity\brain\f451b763-66a1-4ae0-8a77-a34c31eb1e6c\.system_generated\logs'
path = os.path.join(log_dir, 'transcript_full.jsonl')

with open(path, 'r', encoding='utf-8') as f:
    for i, line in enumerate(f):
        if 'red_team.py' in line:
            try:
                d = json.loads(line)
            except Exception:
                continue
            for tc in d.get('tool_calls', []):
                args = tc.get('args', {})
                for k, v in args.items():
                    if isinstance(v, str) and 'red_team.py' in v and len(v) < 200:
                        print(f"Line {i}: tool={tc.get('name')} key={k} path={v}")
                        if 'Content' in args:
                            cnt = args['Content']
                            print(f"  has Content len={len(cnt)} start={repr(cnt[:50])}")
                            if 'AUTHORITATIVE_CASES' in cnt and 'class RedTeamHarness' in cnt:
                                with open('backend/pipeline/red_team.py', 'w', encoding='utf-8') as out:
                                    out.write(cnt)
                                print("--> RESTORED RED_TEAM.PY!")
                                exit(0)
