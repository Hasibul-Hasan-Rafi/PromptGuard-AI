import json

with open(r"C:\Users\ASUS\.gemini\antigravity\brain\f451b763-66a1-4ae0-8a77-a34c31eb1e6c\.system_generated\logs\transcript_full.jsonl", "r", encoding="utf-8") as f:
    for idx, line in enumerate(f):
        data = json.loads(line)
        c = data.get("content", "")
        if "MASTER PRODUCT REQUIREMENTS" in c and data.get("type") == "USER_INPUT":
            print(f"Index {idx}, length: {len(c)}")
            print("Title/Start snippet:")
            print(c[:1000])
            print("="*60)

