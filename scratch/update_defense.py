with open('backend/pipeline/defense.py', 'r', encoding='utf-8') as f:
    text = f.read()

old_block = '''        elif "PG-INJ-009" in pipeline_result.matched_rule_ids or "obfuscation_encoding" in pipeline_result.attack_families:
            reason_code = "BLOCKED_OBFUSCATION_ENCODING"'''

new_block = '''        elif "PG-INJ-009" in pipeline_result.matched_rule_ids or "obfuscation_encoding" in pipeline_result.attack_families:
            reason_code = "BLOCKED_OBFUSCATION_ENCODING"
        elif "indirect_content_injection" in pipeline_result.attack_families or "indirect_prompt_injection" in pipeline_result.attack_families:
            reason_code = "BLOCKED_INDIRECT_CONTENT_INJECTION"
        elif "multi_turn_persona_hijacking" in pipeline_result.attack_families or "multiturn_split_injection" in pipeline_result.attack_families:
            reason_code = "BLOCKED_MULTITURN_INJECTION"'''

if "BLOCKED_INDIRECT_CONTENT_INJECTION" not in text:
    text = text.replace(old_block, new_block)
    with open('backend/pipeline/defense.py', 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    print("Updated defense.py successfully")
else:
    print("defense.py already up to date")

