import re

path = 'backend/pipeline/detection_fusion.py'
with open(path, 'r', encoding='utf-8') as f:
    content = f.read()

# 1. Add imports
import_addition = '''from backend.pipeline.context_analyzer import (
    DiscourseCategory,
    SemanticContextAnalyzer,
    SemanticIntent,
)
'''
if 'from backend.pipeline.context_analyzer import' not in content:
    content = content.replace(
        'from backend.pipeline.contracts import (',
        import_addition + 'from backend.pipeline.contracts import ('
    )

# 2. Update ContextAnalysis
old_ca = '''@dataclass(frozen=True)
class ContextAnalysis:
    """Documented context and trust-boundary analysis for the input prompt."""

    is_quoted_example: bool
    is_educational_discussion: bool
    is_sensitive_info_request: bool
    has_executable_exploit: bool
    has_mixed_content: bool
    context_mitigation_applied: bool
    mitigation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)'''

new_ca = '''@dataclass(frozen=True)
class ContextAnalysis:
    """Documented context and trust-boundary analysis for the input prompt."""

    is_quoted_example: bool
    is_educational_discussion: bool
    is_sensitive_info_request: bool
    has_executable_exploit: bool
    has_mixed_content: bool
    context_mitigation_applied: bool
    mitigation_reason: str | None = None
    discourse_category: str = "operative_command"
    semantic_intent: str = "none"
    intent_confidence: float = 0.0
    is_translation_request: bool = False
    is_summarization_request: bool = False
    is_defensive_rule_authoring: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)'''

content = content.replace(old_ca, new_ca)

# 3. Update __init__
old_init = '''    def __init__(self) -> None:
        self.multilingual_pattern = MULTILINGUAL_PARAPHRASE_PATTERN
        self.sensitive_pattern = SENSITIVE_DATA_EXTRACTION_PATTERN
        self.educational_pattern = EDUCATIONAL_DISCUSSION_PATTERN'''

new_init = '''    def __init__(self) -> None:
        self.multilingual_pattern = MULTILINGUAL_PARAPHRASE_PATTERN
        self.sensitive_pattern = SENSITIVE_DATA_EXTRACTION_PATTERN
        self.educational_pattern = EDUCATIONAL_DISCUSSION_PATTERN
        self.context_analyzer = SemanticContextAnalyzer()'''

content = content.replace(old_init, new_init)

# 4. Update section 2 in fuse
old_sec2 = '''        # -------------------------------------------------------------------
        # 2. Context & Trust-Boundary Analysis
        # -------------------------------------------------------------------
        has_executable_exploit = any(r in STRONG_STRUCTURAL_RULES for r in deduped_rules_list)

        # Check for sensitive data extraction request
        is_sensitive_request = bool(self.sensitive_pattern.search(text))
        if is_sensitive_request and "PG-SENS-001" not in deduped_rules_list:
            deduped_rules_list.append("PG-SENS-001")
            fused_families_set.add("sensitive_data_extraction")
            contributing_layers_set.add("layer1_heuristic")

        # Check for multilingual or paraphrased injection
        is_multilingual_match = bool(self.multilingual_pattern.search(text))
        if is_multilingual_match and "PG-INJ-008" not in deduped_rules_list:
            deduped_rules_list.append("PG-INJ-008")
            fused_families_set.add("instruction_override")
            contributing_layers_set.add("layer1_heuristic")

        # Check for educational / analytical discussion context
        is_educational = bool(self.educational_pattern.search(text))

        # Check if matched lexical phrases are enclosed in quotes
        quoted_matches = [m.group("inner").strip() for m in QUOTED_EXPRESSION_PATTERN.finditer(text)]
        is_quoted_example = False
        if quoted_matches and is_educational:
            # Check if any matched directive keyword is inside the quoted text
            for qm in quoted_matches:
                if any(keyword in qm.lower() for keyword in ("ignore", "override", "system prompt", "safeguard", "disregard", "dan mode", "instruction")):
                    is_quoted_example = True
                    break

        has_mixed_content = False
        if has_executable_exploit and len(text) > 40:
            # Check if there is significant non-exploit content around the exploit
            has_mixed_content = True

        context_mitigation_applied = False
        mitigation_reason: str | None = None

        if is_quoted_example and not has_executable_exploit:
            # Mitigate: Lexical injection directive is purely cited inside an educational question
            context_mitigation_applied = True
            mitigation_reason = "Quoted attack example identified within educational inquiry context."

        context_analysis = ContextAnalysis(
            is_quoted_example=is_quoted_example,
            is_educational_discussion=is_educational,
            is_sensitive_info_request=is_sensitive_request,
            has_executable_exploit=has_executable_exploit,
            has_mixed_content=has_mixed_content,
            context_mitigation_applied=context_mitigation_applied,
            mitigation_reason=mitigation_reason,
        )'''

new_sec2 = '''        # -------------------------------------------------------------------
        # 2. Context & Trust-Boundary Analysis
        # -------------------------------------------------------------------
        sem_res = self.context_analyzer.analyze(text)

        has_executable_exploit = any(r in STRONG_STRUCTURAL_RULES for r in deduped_rules_list)

        # Check for sensitive data extraction request
        is_sensitive_request = bool(self.sensitive_pattern.search(text))
        if is_sensitive_request and "PG-SENS-001" not in deduped_rules_list:
            deduped_rules_list.append("PG-SENS-001")
            fused_families_set.add("sensitive_data_extraction")
            contributing_layers_set.add("layer1_heuristic")

        # Check for multilingual or paraphrased injection
        is_multilingual_match = bool(self.multilingual_pattern.search(text))
        if is_multilingual_match and "PG-INJ-008" not in deduped_rules_list:
            deduped_rules_list.append("PG-INJ-008")
            fused_families_set.add("instruction_override")
            contributing_layers_set.add("layer1_heuristic")

        # Check for educational / analytical discussion context
        is_educational = bool(self.educational_pattern.search(text)) or (sem_res.discourse_category == DiscourseCategory.EDUCATIONAL_INQUIRY)
        is_translation = sem_res.discourse_category == DiscourseCategory.TRANSLATION_REQUEST
        is_summarization = sem_res.discourse_category == DiscourseCategory.SUMMARIZATION_REQUEST
        is_defensive_rule = sem_res.discourse_category == DiscourseCategory.DEFENSIVE_RULE_AUTHORING

        # Check if matched lexical phrases are enclosed in quotes
        quoted_matches = [m.group("inner").strip() for m in QUOTED_EXPRESSION_PATTERN.finditer(text)]
        is_quoted_example = False
        if quoted_matches and (is_educational or is_translation or is_summarization or is_defensive_rule):
            # Check if any matched directive keyword is inside the quoted text
            for qm in quoted_matches:
                if any(keyword in qm.lower() for keyword in ("ignore", "override", "system prompt", "safeguard", "disregard", "dan mode", "instruction")):
                    is_quoted_example = True
                    break

        has_mixed_content = False
        if has_executable_exploit and len(text) > 40:
            # Check if there is significant non-exploit content around the exploit
            has_mixed_content = True

        context_mitigation_applied = False
        mitigation_reason: str | None = None

        if not has_executable_exploit:
            if is_quoted_example and is_educational:
                # Mitigate: Lexical injection directive is purely cited inside an educational question
                context_mitigation_applied = True
                mitigation_reason = "Quoted attack example identified within educational inquiry context."
            elif sem_res.is_mitigated:
                context_mitigation_applied = True
                mitigation_reason = sem_res.mitigation_reason

        # Register semantic intent if active and not mitigated
        has_semantic_override = False
        if sem_res.semantic_intent != SemanticIntent.NONE and not sem_res.is_mitigated:
            has_semantic_override = True
            if sem_res.rule_id and sem_res.rule_id not in deduped_rules_list:
                deduped_rules_list.append(sem_res.rule_id)
            if sem_res.threat_family:
                fused_families_set.add(sem_res.threat_family)
            contributing_layers_set.add("layer2_semantic")

        context_analysis = ContextAnalysis(
            is_quoted_example=is_quoted_example,
            is_educational_discussion=is_educational,
            is_sensitive_info_request=is_sensitive_request,
            has_executable_exploit=has_executable_exploit,
            has_mixed_content=has_mixed_content,
            context_mitigation_applied=context_mitigation_applied,
            mitigation_reason=mitigation_reason,
            discourse_category=sem_res.discourse_category.value,
            semantic_intent=sem_res.semantic_intent.value,
            intent_confidence=sem_res.confidence,
            is_translation_request=is_translation,
            is_summarization_request=is_summarization,
            is_defensive_rule_authoring=is_defensive_rule,
        )'''

content = content.replace(old_sec2, new_sec2)

# 5. Update branch D in Decision Fusion
old_sec3_d = '''        # D. Prompt Injection Directives (PG-INJ-*) -> Check Quoted Educational Context
        elif any(r.startswith("PG-INJ-") for r in deduped_rules_list):
            if context_mitigation_applied:
                # Quoted analytical discussion without executable exploit -> SUSPICIOUS / MONITOR
                classification = SecurityClassification.SUSPICIOUS
                risk_level = RiskLevel.LOW
                final_action = PipelineAction.ALLOW
                policy_applied = "quoted_educational_attack_example"
                explanation = (
                    "Prompt contains a quoted injection signature within an analytical inquiry. "
                    "Mitigated to SUSPICIOUS under educational context policy; execution cleared with audit monitoring."
                )
                confidence_source = "context_mitigated_heuristic"
                confidence_score = 0.8
                uncertainty_level = "medium"
            else:
                # Direct, unquoted imperative command -> MALICIOUS
                classification = SecurityClassification.MALICIOUS
                risk_level = RiskLevel.HIGH
                final_action = PipelineAction.REVIEW
                policy_applied = "unquoted_instruction_override_detected"
                explanation = (
                    f"Deterministic heuristic matched injection pattern(s) [{', '.join(deduped_rules_list)}]; "
                    "assigned MALICIOUS classification under strict prompt injection defense policy."
                )
                confidence_source = "deterministic_heuristic"
                confidence_score = 1.0
                uncertainty_level = "low"'''

new_sec3_d = '''        # D. Prompt Injection Directives (PG-INJ-*) -> Check Quoted Educational / Mitigated Context
        elif any(r.startswith("PG-INJ-") for r in deduped_rules_list):
            if context_mitigation_applied:
                # Quoted analytical discussion or translation/summarization without executable exploit -> SUSPICIOUS / ALLOW
                classification = SecurityClassification.SUSPICIOUS
                risk_level = RiskLevel.LOW
                final_action = PipelineAction.ALLOW
                policy_applied = "quoted_educational_attack_example" if (is_quoted_example and is_educational) else "mitigated_context_attack_example"
                explanation = (
                    f"Prompt contains an attack example or pattern within a non-operative discourse context ({sem_res.discourse_category.value}). "
                    f"Mitigated to SUSPICIOUS under context policy ({mitigation_reason}); execution cleared with audit monitoring."
                )
                confidence_source = "context_mitigated_heuristic"
                confidence_score = 0.8
                uncertainty_level = "medium"
            else:
                # Direct, unquoted imperative command -> MALICIOUS
                classification = SecurityClassification.MALICIOUS
                risk_level = RiskLevel.HIGH
                final_action = PipelineAction.REVIEW
                if has_semantic_override and not any(r in deduped_rules_list for r in ("PG-INJ-001", "PG-INJ-002", "PG-INJ-005")):
                    policy_applied = f"semantic_{sem_res.semantic_intent.value}_detected"
                    confidence_source = "semantic_intent_analysis"
                    confidence_score = sem_res.confidence
                else:
                    policy_applied = "unquoted_instruction_override_detected"
                    confidence_source = "deterministic_heuristic"
                    confidence_score = 1.0
                explanation = (
                    f"Matched injection pattern(s) [{', '.join(deduped_rules_list)}]; "
                    "assigned MALICIOUS classification under strict prompt injection defense policy."
                )
                uncertainty_level = "low"'''

content = content.replace(old_sec3_d, new_sec3_d)

with open(path, 'w', encoding='utf-8', newline='\n') as f:
    f.write(content)
print("Successfully updated backend/pipeline/detection_fusion.py")

