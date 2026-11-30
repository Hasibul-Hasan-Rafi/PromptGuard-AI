with open('backend/pipeline/detection_fusion.py', 'r', encoding='utf-8') as f:
    df_text = f.read()

df_text = df_text.replace("intent_confidence=sem_res.confidence", "intent_confidence=sem_res.intent_confidence")
df_text = df_text.replace("confidence_score = sem_res.confidence", "confidence_score = sem_res.intent_confidence")
with open('backend/pipeline/detection_fusion.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(df_text)
print("Updated detection_fusion.py successfully")
