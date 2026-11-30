import json

with open(r"C:\Users\ASUS\.gemini\antigravity\brain\f451b763-66a1-4ae0-8a77-a34c31eb1e6c\.system_generated\logs\transcript_full.jsonl", "r", encoding="utf-8") as f:
    for idx, line in enumerate(f):
        if idx in (2107, 2820):
            data = json.loads(line)
            c = data.get("content", "")
            print(f"=== FULL CONTENT OF INDEX {idx} ===")
            print(c)
            print("="*80)

