with open('backend/pipeline/explanation.py', 'r', encoding='utf-8') as f:
    text = f.read()

# 1. Add SEMANTIC_INTENT_ANALYSIS to ClassificationMethod
old_cm = '''class ClassificationMethod(str, Enum):
    """Documented origin of an attack-family classification."""

    OBSERVED_RULE = "observed_rule"
    HEURISTIC_INFERENCE = "heuristic_inference"
    MODEL_PREDICTION = "model_prediction"
    MULTI_TURN_AGGREGATION = "multi_turn_aggregation"
    INDIRECT_INSPECTION = "indirect_inspection"'''

new_cm = '''class ClassificationMethod(str, Enum):
    """Documented origin of an attack-family classification."""

    OBSERVED_RULE = "observed_rule"
    HEURISTIC_INFERENCE = "heuristic_inference"
    MODEL_PREDICTION = "model_prediction"
    MULTI_TURN_AGGREGATION = "multi_turn_aggregation"
    INDIRECT_INSPECTION = "indirect_inspection"
    SEMANTIC_INTENT_ANALYSIS = "semantic_intent_analysis"'''

text = text.replace(old_cm, new_cm)

# 2. Add context_analysis evidence items before section 3 (Layer 4)
old_sec3 = '''    # -------------------------------------------------------------
    # 3. Layer 4 Multi-Turn Evidence Attribution
    # -------------------------------------------------------------'''

new_sec3 = '''    # -------------------------------------------------------------
    # Context Analysis & Semantic Intent Evidence Attribution
    # -------------------------------------------------------------
    ctx_analysis = getattr(pipeline_result, "context_analysis", None)
    if isinstance(ctx_analysis, dict):
        if ctx_analysis.get("context_mitigation_applied"):
            evidence_items.append(
                EvidenceItem(
                    evidence_id=f"ev_ctx_mitigation_{len(evidence_items) + 1}",
                    source_layer="context_analyzer",
                    evidence_type="context_mitigation",
                    description=f"Context mitigation applied: {ctx_analysis.get('mitigation_reason', 'Non-operative analytical discourse identified.')}",
                    view_name="raw",
                    offset_mapping_note="Mitigated based on speech-act discourse classification.",
                )
            )
            contributing_factors.append(f"Context mitigation applied ({ctx_analysis.get('discourse_category', 'non_operative')}).")
        sem_intent = ctx_analysis.get("semantic_intent")
        if sem_intent and sem_intent != "none":
            evidence_items.append(
                EvidenceItem(
                    evidence_id=f"ev_sem_intent_{len(evidence_items) + 1}",
                    source_layer="context_analyzer",
                    evidence_type="semantic_intent_analysis",
                    description=f"Semantic intent analysis detected intent: {sem_intent}.",
                    confidence=float(ctx_analysis.get("intent_confidence", 1.0)),
                    view_name="raw",
                    offset_mapping_note="Identified via semantic intent parsing and speech-act structure.",
                )
            )
            contributing_factors.append(f"Semantic intent detected: {sem_intent}.")

    # -------------------------------------------------------------
    # 3. Layer 4 Multi-Turn Evidence Attribution
    # -------------------------------------------------------------'''

text = text.replace(old_sec3, new_sec3)

# 3. Update attack family attributions
old_attributions = '''        elif fam == "multiturn_split_injection":
            method = ClassificationMethod.MULTI_TURN_AGGREGATION
            src = "layer4_session_tracker"
        elif fam == "indirect_prompt_injection":
            method = ClassificationMethod.INDIRECT_INSPECTION
            src = "layer5_indirect_inspector"'''

new_attributions = '''        elif fam in ("multiturn_split_injection", "multi_turn_persona_hijacking"):
            method = ClassificationMethod.MULTI_TURN_AGGREGATION
            src = "layer4_session_tracker"
        elif fam in ("indirect_prompt_injection", "indirect_content_injection"):
            method = ClassificationMethod.INDIRECT_INSPECTION
            src = "layer5_indirect_inspector"
        elif "semantic" in getattr(pipeline_result, "policy_applied", ""):
            method = ClassificationMethod.SEMANTIC_INTENT_ANALYSIS
            src = "semantic_context_analyzer"'''

text = text.replace(old_attributions, new_attributions)

with open('backend/pipeline/explanation.py', 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
print("Updated explanation.py successfully")

