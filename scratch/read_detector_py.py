import sys
sys.stdout.reconfigure(encoding='utf-8')

with open('backend/detector.py', 'r', encoding='utf-8') as f:
    text = f.read()

print("Length of backend/detector.py:", len(text))

# Let's inspect detect_prompt_injection and analyze_prompt_injection
idx = text.find("def detect_prompt_injection")
if idx != -1:
    print(text[idx:idx+1500])

idx2 = text.find("class HybridPromptDetector")
if idx2 != -1:
    print(text[idx2:idx2+1500])

