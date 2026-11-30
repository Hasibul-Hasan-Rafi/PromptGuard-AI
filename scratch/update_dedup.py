with open('backend/pipeline/detection_fusion.py', 'r', encoding='utf-8') as f:
    text = f.read()

target = """        # Register semantic intent if active and not mitigated
        has_semantic_override = False
        if sem_res.semantic_intent != SemanticIntent.NONE and not sem_res.is_mitigated:
            has_semantic_override = True
            if sem_res.rule_id and sem_res.rule_id not in deduped_rules_list:
                deduped_rules_list.append(sem_res.rule_id)
            if sem_res.threat_family:
                fused_families_set.add(sem_res.threat_family)
            contributing_layers_set.add("layer2_semantic")"""

replacement = """        # Register semantic intent if active and not mitigated
        has_semantic_override = False
        if sem_res.semantic_intent != SemanticIntent.NONE and not sem_res.is_mitigated:
            has_semantic_override = True
            if sem_res.rule_id and sem_res.rule_id not in deduped_rules_list:
                if not (sem_res.semantic_intent == SemanticIntent.INSTRUCTION_OVERRIDE and any(r in deduped_rules_list for r in ("PG-INJ-001", "PG-INJ-002", "PG-INJ-008"))):
                    deduped_rules_list.append(sem_res.rule_id)
            if sem_res.threat_family:
                fused_families_set.add(sem_res.threat_family)
            contributing_layers_set.add("layer2_semantic")"""

text = text.replace(target, replacement)
with open('backend/pipeline/detection_fusion.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print("Updated detection_fusion.py deduplication")

