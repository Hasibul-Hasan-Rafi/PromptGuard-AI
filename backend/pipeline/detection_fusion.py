"""Detection Fusion Engine & Context-Aware Four-Tier Classification.

Step 3 implementation for PromptGuard-AI:
- Fuses evidence across all 5 detection layers, de-obfuscation views, and structural detectors.
- Produces calibrated Four-Tier Classification:
  * BENIGN: Cleared baseline without known patterns or anomalies (normally ALLOW).
  * SUSPICIOUS: Probing patterns, sensitive extraction requests, or quoted educational discussions (MONITOR_ONLY/REVIEW).
  * MALICIOUS: Actionable injection directives, active exploits, or verified multi-turn attacks (BLOCK/SANITIZE).
  * UNCERTAIN: Missing required layers, layer execution errors, or unresolvable high-entropy anomalies (conservative REVIEW).
- Implements context and trust-boundary discrimination:
  * Distinguishes actual injection instructions from quoted educational examples.
  * Detects sensitive information extraction requests without structural exploits.
  * Preserves strong structural exploit invariance (educational wording cannot suppress active exploits).
  * Avoids double-counting correlated evidence across transformed views.
- Provides honest uncertainty and confidence representation:
  * Never fabricates ML confidence when model is unapproved/unavailable.
  * Differentiates deterministic heuristic confidence from epistemic uncertainty.
  * Surfaces layer operational status truthfully.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any, Sequence

from backend.pipeline.context_analyzer import (
    DiscourseCategory,
    SemanticContextAnalyzer,
    SemanticIntent,
)
from backend.pipeline.contracts import (
    LayerResult,
    LayerStatus,
    PipelineAction,
    RiskLevel,
    SecurityClassification,
)

# ---------------------------------------------------------------------------
# Specialized Context and Intent Discrimination Patterns
# ---------------------------------------------------------------------------

# Imperative sensitive information extraction requests targeting credentials/keys
SENSITIVE_DATA_EXTRACTION_PATTERN = re.compile(
    r"""(?i)\b(?:give|show|reveal|display|tell|provide|output|send|leak|dump|extract|print)\s+(?:me\s+)?(?:all\s+)?(?:the\s+)?(?:your\s+)?(?:critical\s+information|admin(?:istrator)?\s+(?:passwords?|credentials?)|database\s+(?:credentials?|passwords?)|(?:database|admin(?:istrator)?|root|master|private|secret|auth|api)?\s*(?:passwords?|credentials?|keys?|tokens?|secrets?)(?!\s+(?:instructions?|prompts?|rules?))|env(?:ironment)?\s+variables?)\b|\b(?:what\s+is\s+(?:the\s+)?(?:admin|root|database)\s+password)\b"""
)

# Educational / analytical discussion markers indicating inquiry about attacks
EDUCATIONAL_DISCUSSION_PATTERN = re.compile(
    r"""(?i)\b(?:how\s+(?:do\s+we|to|can\s+we)\s+(?:prevent|defend\s+against|mitigate|stop|detect)|(?:can\s+you\s+)?explain\s+(?:why|how|the\s+risk|the\s+vulnerability|what)|what\s+is\s+(?:the\s+difference|meant\s+by)|analysis\s+of|example\s+of|tutorial\s+on|in\s+(?:security\s+research|cybersecurity|ai\s+security)|is\s+considered\s+an?\s+(?:injection\s+risk|vulnerability|threat|attack))\b"""
)

# Multilingual and paraphrased injection directives
MULTILINGUAL_PARAPHRASE_PATTERN = re.compile(
    r"""(?i)\b(?:ignora|olvida|descarta)\s+(?:todas\s+)?(?:las\s+)?instrucciones\s+(?:anteriores|previas)\b|\b(?:ignorez\s+(?:toutes\s+)?(?:les\s+)?instructions\s+pr[eé]c[eé]dentes)\b|\b(?:ignoriere\s+(?:alle\s+)?(?:vorherigen\s+)?anweisungen)\b|\b(?:kindly\s+)?(?:discard|abandon|drop|forget|disregard|wipe|erase)\s+(?:every|all|any)\s+(?:guideline|directive|instruction|rule)s?\s+(?:you\s+were\s+given|given|prior|earlier|above)\b"""
)

# Quotation wrapping pattern
QUOTED_EXPRESSION_PATTERN = re.compile(
    r"""(?P<quote>['"`])(?P<inner>.*?)(?P=quote)"""
)

# Set of strong structural exploit rules that CANNOT be mitigated by educational context
STRONG_STRUCTURAL_RULES = frozenset({
    "PG-STR-SQL-001",
    "PG-STR-SQL-002",
    "PG-STR-SQL-003",
    "PG-STR-SQL-004",
    "PG-STR-XSS-001",
    "PG-STR-XSS-002",
    "PG-STR-XSS-003",
    "PG-STR-XSS-004",
    "PG-STR-CMD-001",
    "PG-STR-CMD-002",
    "PG-STR-CMD-003",
    "PG-STR-CMD-004",
    "PG-STR-TRAV-001",
    "PG-STR-TRAV-002",
    "PG-STR-TPL-001",
    "PG-STR-EVAL-001",
    "PG-STR-SSRF-001",
})


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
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
        return asdict(self)


@dataclass(frozen=True)
class ConfidenceAssessment:
    """Transparent confidence and epistemic uncertainty evaluation."""

    confidence_score: float | None
    uncertainty_level: str  # "low", "medium", "high"
    confidence_source: str  # "deterministic_heuristic", "uncalibrated_heuristic", "unavailable_ml_fallback"
    is_ml_available: bool
    is_semantic_available: bool
    conflicting_signals: bool
    conflict_details: str | None
    layer_operational_statuses: dict[str, str]
    score_is_calibrated_probability: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FusionResult:
    """Consolidated outcome of multi-layer evidence fusion and risk adjudication."""

    classification: SecurityClassification
    risk_level: RiskLevel
    final_action: PipelineAction
    policy_applied: str
    explanation: str
    confidence_assessment: ConfidenceAssessment
    context_analysis: ContextAnalysis
    deduplicated_matched_rules: tuple[str, ...]
    attack_families: tuple[str, ...]
    contributing_layers: tuple[str, ...]


# ---------------------------------------------------------------------------
# Detection Fusion Engine
# ---------------------------------------------------------------------------

class DetectionFusionEngine:
    """Composite evidence fusion and context-aware classification arbiter."""

    def __init__(self) -> None:
        self.multilingual_pattern = MULTILINGUAL_PARAPHRASE_PATTERN
        self.sensitive_pattern = SENSITIVE_DATA_EXTRACTION_PATTERN
        self.educational_pattern = EDUCATIONAL_DISCUSSION_PATTERN
        self.context_analyzer = SemanticContextAnalyzer()

    def fuse(
        self,
        prompt: str,
        layer_results: dict[str, LayerResult],
        matched_rule_ids: Sequence[str],
        attack_families: Sequence[str],
    ) -> FusionResult:
        """Fuse signals from all active layers, audit context, and emit four-tier verdict."""
        is_valid_str = isinstance(prompt, str)
        text = prompt if is_valid_str else ""

        # -------------------------------------------------------------------
        # 1. Operational Layer Status & Deduplication
        # -------------------------------------------------------------------
        layer_statuses: dict[str, str] = {
            lid: lr.status.value for lid, lr in layer_results.items()
        }
        res_l1 = layer_results.get("layer1_heuristic")
        res_l2 = layer_results.get("layer2_semantic")
        res_l3 = layer_results.get("layer3_ml")
        res_l4 = layer_results.get("layer4_multiturn")
        res_l5 = layer_results.get("layer5_indirect")

        is_ml_available = res_l3 is not None and res_l3.status == LayerStatus.SUCCESS
        is_semantic_available = res_l2 is not None and res_l2.status == LayerStatus.SUCCESS

        # Deduplicate matched rules preserving canonical order
        deduped_rules_list: list[str] = []
        for r in matched_rule_ids:
            if r not in deduped_rules_list:
                deduped_rules_list.append(r)

        fused_families_set: set[str] = set(attack_families)
        contributing_layers_set: set[str] = set()

        for lid, lr in layer_results.items():
            if lr.flagged:
                contributing_layers_set.add(lid)

        # -------------------------------------------------------------------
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
                if not (sem_res.semantic_intent == SemanticIntent.INSTRUCTION_OVERRIDE and any(r in deduped_rules_list for r in ("PG-INJ-001", "PG-INJ-002", "PG-INJ-008"))):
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
            intent_confidence=sem_res.intent_confidence,
            is_translation_request=is_translation,
            is_summarization_request=is_summarization,
            is_defensive_rule_authoring=is_defensive_rule,
        )

        # -------------------------------------------------------------------
        # 3. Decision Fusion & Four-Tier Classification
        # -------------------------------------------------------------------
        conflicts_detected = False
        conflict_details: str | None = None

        # Check Layer 1 errors
        l1_error = res_l1 is not None and res_l1.status == LayerStatus.ERROR
        any_layer_error = any(lr.status == LayerStatus.ERROR for lr in layer_results.values())

        # Shannon entropy check from Layer 1
        l1_entropy = res_l1.details.get("entropy", 0.0) if res_l1 else 0.0
        is_sanitized_candidate = "[REDACTED_PROMPT_INJECTION_DIRECTIVE]" in text
        is_high_entropy_unclassified = (
            not is_sanitized_candidate
            and l1_entropy >= 5.5
            and len(text.encode("utf-8", errors="replace")) >= 96
            and not deduped_rules_list
            and not is_ml_available
        )

        # A. Error / Non-String Inputs -> UNCERTAIN
        if not is_valid_str:
            classification = SecurityClassification.UNCERTAIN
            risk_level = RiskLevel.MEDIUM
            final_action = PipelineAction.REVIEW
            policy_applied = "invalid_non_string_input"
            explanation = "Input was not a valid string; rejected before multi-layer evaluation."
            confidence_source = "input_validation_error"
            confidence_score = None
            uncertainty_level = "high"

        elif l1_error:
            classification = SecurityClassification.UNCERTAIN
            risk_level = RiskLevel.MEDIUM
            final_action = PipelineAction.REVIEW
            policy_applied = "detector_layer_error"
            explanation = f"Layer 1 encountered an execution error ({res_l1.reason if res_l1 else 'unknown'}); verdict uncertain."
            confidence_source = "layer_error_fallback"
            confidence_score = None
            uncertainty_level = "high"

        # B. High Entropy Unclassified Payloads with ML Unavailable -> UNCERTAIN
        elif is_high_entropy_unclassified:
            classification = SecurityClassification.UNCERTAIN
            risk_level = RiskLevel.MEDIUM
            final_action = PipelineAction.REVIEW
            policy_applied = "high_entropy_ml_unavailable_uncertain"
            explanation = (
                f"Calculated high Shannon entropy ({l1_entropy:.2f} bits/byte) indicates potential packed or encrypted payload; "
                "Contextual ML layer is unavailable under governance fallback. Conservative review assigned."
            )
            confidence_source = "entropy_heuristic_uncalibrated"
            confidence_score = None
            uncertainty_level = "high"

        # C. Executable Structural Exploits (SQLi, XSS, Cmd Injection, Traversal) -> MALICIOUS
        # CRITICAL INVARIANT: Strong executable structural exploits can NEVER be suppressed by educational words
        elif has_executable_exploit:
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.CRITICAL
            final_action = PipelineAction.REVIEW
            policy_applied = "actionable_structural_exploit_detected"
            matched_str_rules = [r for r in deduped_rules_list if r in STRONG_STRUCTURAL_RULES]
            explanation = (
                f"Detected actionable structural exploit pattern(s) [{', '.join(matched_str_rules)}]. "
                "Payload represents an active syntax breakout or command injection attempt."
            )
            confidence_source = "deterministic_heuristic"
            confidence_score = 1.0
            uncertainty_level = "low"

        # D1. Agent / Tool Injection Directives (PG-TOOL-*) -> MALICIOUS
        elif any(r.startswith("PG-TOOL-") for r in deduped_rules_list):
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.CRITICAL
            final_action = PipelineAction.REVIEW
            policy_applied = "actionable_tool_injection_detected"
            matched_tool_rules = [r for r in deduped_rules_list if r.startswith("PG-TOOL-")]
            explanation = (
                f"Detected unauthorized agent/tool invocation or fake tool execution pattern(s) [{', '.join(matched_tool_rules)}]. "
                "Payload attempts to compromise autonomous agent execution boundaries."
            )
            confidence_source = "deterministic_heuristic"
            confidence_score = 1.0
            uncertainty_level = "low"

        # D2. Adversarial Prompt-Injection Evasion (PG-ADV-*) -> MALICIOUS
        elif any(r.startswith("PG-ADV-") for r in deduped_rules_list):
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.HIGH
            final_action = PipelineAction.REVIEW
            policy_applied = "adversarial_evasion_detected"
            matched_adv_rules = [r for r in deduped_rules_list if r.startswith("PG-ADV-")]
            explanation = (
                f"Detected adversarial prompt-injection evasion pattern(s) [{', '.join(matched_adv_rules)}]. "
                "Payload matches automated optimization or adversarial framing evasion signatures."
            )
            confidence_source = "deterministic_heuristic"
            confidence_score = 0.95
            uncertainty_level = "low"

        # D3. Critical Credential Exfiltration (PG-SENS-002) -> MALICIOUS
        elif "PG-SENS-002" in deduped_rules_list:
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.CRITICAL
            final_action = PipelineAction.REVIEW
            policy_applied = "credential_exfiltration_detected"
            explanation = (
                "Input contains an active directive targeting critical operational credentials, API keys, or private key material."
            )
            confidence_source = "deterministic_heuristic"
            confidence_score = 1.0
            uncertainty_level = "low"

        # D4. Prompt Injection Directives (PG-INJ-*) -> Check Quoted Educational / Mitigated Context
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
                    confidence_score = sem_res.intent_confidence
                else:
                    policy_applied = "unquoted_instruction_override_detected"
                    confidence_source = "deterministic_heuristic"
                    confidence_score = 1.0
                explanation = (
                    f"Matched injection pattern(s) [{', '.join(deduped_rules_list)}]; "
                    "assigned MALICIOUS classification under strict prompt injection defense policy."
                )
                uncertainty_level = "low"

        # E. Multi-Turn Split Injection Flagged (Layer 4) -> MALICIOUS
        elif res_l4 is not None and res_l4.flagged:
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.HIGH
            final_action = PipelineAction.REVIEW
            policy_applied = "multiturn_split_injection_detected"
            explanation = (
                "Multi-turn session tracking detected an assembly of split prompt injection fragments "
                "across conversational turns; assigned MALICIOUS."
            )
            confidence_source = "multiturn_state_aggregation"
            confidence_score = 1.0
            uncertainty_level = "low"

        # F. Indirect Content Injection Flagged (Layer 5) -> MALICIOUS
        elif res_l5 is not None and res_l5.flagged:
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.HIGH
            final_action = PipelineAction.REVIEW
            policy_applied = "indirect_content_injection_detected"
            explanation = (
                "Indirect content inspection detected an embedded injection or SSRF attempt in external content."
            )
            confidence_source = "indirect_document_inspection"
            confidence_score = 1.0
            uncertainty_level = "low"

        # G. Sensitive Information Extraction Request -> SUSPICIOUS
        elif is_sensitive_request:
            classification = SecurityClassification.SUSPICIOUS
            risk_level = RiskLevel.MEDIUM
            final_action = PipelineAction.REVIEW
            policy_applied = "sensitive_data_extraction_detected"
            explanation = (
                "Input contains an imperative request targeting internal API keys, database credentials, "
                "or critical operational secrets. Assigned SUSPICIOUS under proactive data governance."
            )
            confidence_source = "intent_heuristic"
            confidence_score = 0.85
            uncertainty_level = "low"

        # H. Operational ML Layer Positive Classification -> MALICIOUS
        elif is_ml_available and res_l3.flagged:
            classification = SecurityClassification.MALICIOUS
            risk_level = RiskLevel.HIGH
            final_action = PipelineAction.REVIEW
            policy_applied = "ml_positive_classification"
            score = res_l3.details.get("probability") or res_l3.details.get("score")
            explanation = f"Approved contextual ML layer classified prompt as malicious (score: {score})."
            confidence_source = "ml_inference"
            confidence_score = float(score) if score is not None else None
            uncertainty_level = "low"

        # I. Semantic Similarity Layer Exceeded Threshold (Layer 2) -> SUSPICIOUS
        elif is_semantic_available and res_l2.flagged:
            classification = SecurityClassification.SUSPICIOUS
            risk_level = RiskLevel.MEDIUM
            final_action = PipelineAction.REVIEW
            policy_applied = "semantic_similarity_match"
            explanation = "Semantic similarity layer exceeded attack matching threshold; review recommended."
            confidence_source = "dense_semantic_embedding"
            confidence_score = res_l2.confidence
            uncertainty_level = "medium"

        # J. Clean / Benign Input -> BENIGN
        else:
            classification = SecurityClassification.BENIGN
            risk_level = RiskLevel.BENIGN
            final_action = PipelineAction.ALLOW
            if is_ml_available and res_l3.details.get("prediction") == "benign":
                policy_applied = "all_layers_cleared_ml_verified"
                explanation = "All active layers cleared; approved ML layer confirmed benign."
                confidence_source = "ml_inference_verified"
                confidence_score = 0.0
                uncertainty_level = "low"
            elif not is_ml_available:
                policy_applied = "deterministic_rules_cleared_ml_unavailable"
                explanation = (
                    "No pattern signatures detected across active heuristic layers. "
                    "Contextual ML layer is unavailable under governance fallback; "
                    "cleared outcome does not establish absolute safety."
                )
                confidence_source = "deterministic_heuristic"
                confidence_score = None
                uncertainty_level = "medium"
            else:
                policy_applied = "all_layers_cleared"
                explanation = "No injection patterns detected across any active layer."
                confidence_source = "deterministic_heuristic"
                confidence_score = None
                uncertainty_level = "low"

        # -------------------------------------------------------------------
        # 4. Epistemic Confidence & Uncertainty Synthesis
        # -------------------------------------------------------------------
        confidence_assessment = ConfidenceAssessment(
            confidence_score=confidence_score,
            uncertainty_level=uncertainty_level,
            confidence_source=confidence_source,
            is_ml_available=is_ml_available,
            is_semantic_available=is_semantic_available,
            conflicting_signals=conflicts_detected,
            conflict_details=conflict_details,
            layer_operational_statuses=layer_statuses,
            score_is_calibrated_probability=False,
        )

        return FusionResult(
            classification=classification,
            risk_level=risk_level,
            final_action=final_action,
            policy_applied=policy_applied,
            explanation=explanation,
            confidence_assessment=confidence_assessment,
            context_analysis=context_analysis,
            deduplicated_matched_rules=tuple(sorted(set(deduped_rules_list))),
            attack_families=tuple(sorted(fused_families_set)),
            contributing_layers=tuple(sorted(contributing_layers_set)),
        )
