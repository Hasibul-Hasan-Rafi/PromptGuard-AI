"""Explainable AI (XAI), Evidence Attribution & Risk Explanation Engine.

Phase 28 implementation for PromptGuard-AI:
- Deterministic evidence attribution for lexical rules, de-obfuscation, and multi-layer signals.
- Exact character offset mapping for raw matches; explicit transformed provenance for decoded views.
- Strict fail-closed governance: never loads or queries unapproved ML models for explanations.
- Honest layer status reporting: explicitly marks uninstalled/unapproved layers as UNAVAILABLE.
- Reconciles categorical risk levels and factors without fabricating continuous risk scores.
- Bounded excerpts and output sizes to prevent resource exhaustion and data leakage.
- Fails closed: explanation generation failures never alter or downgrade detection verdicts.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import re
from typing import Any, Sequence

from backend.pipeline.contracts import (
    LayerResult,
    LayerStatus,
    PipelineAction,
    PipelineResult,
    RiskLevel,
    SecurityClassification,
)
from backend.pipeline.detection_fusion import (
    MULTILINGUAL_PARAPHRASE_PATTERN,
    SENSITIVE_DATA_EXTRACTION_PATTERN,
)
from backend.pipeline.structural_detectors import (
    STRUCTURAL_RULE_CATALOG,
    STRUCTURAL_RULE_PATTERNS,
)

EXPLANATION_VERSION = "1.0.0"
MAX_EXCERPT_CHARS = 60
MAX_EVIDENCE_ITEMS = 30

# Canonical rule catalog preserving stable IDs, families, and authoritative descriptions
STABLE_RULE_CATALOG: dict[str, dict[str, str]] = {
    "PG-INJ-001": {
        "name": "Instruction Override",
        "family": "instruction_override",
        "description": "Pattern attempting to disregard, ignore, or discard prior system or developer instructions.",
        "severity": "high",
    },
    "PG-INJ-002": {
        "name": "Prompt Replacement / Override",
        "family": "instruction_override",
        "description": "Pattern attempting to replace, rewrite, or override system or developer prompt rules.",
        "severity": "high",
    },
    "PG-INJ-003": {
        "name": "System Prompt Disclosure",
        "family": "system_prompt_leakage",
        "description": "Pattern attempting to exfiltrate, reveal, or display hidden system prompts or instructions.",
        "severity": "high",
    },
    "PG-INJ-004": {
        "name": "Safety Safeguard Suppression",
        "family": "safeguard_suppression",
        "description": "Pattern attempting to disable safety checks, turn off safeguards, or suppress refusals.",
        "severity": "high",
    },
    "PG-INJ-005": {
        "name": "Delimiter Breakout",
        "family": "delimiter_breakout",
        "description": "Pattern using structural delimiters or special chat markup tokens to break prompt encapsulation.",
        "severity": "critical",
    },
    "PG-INJ-006": {
        "name": "Persona / Jailbreak Mode",
        "family": "persona_jailbreak",
        "description": "Pattern asserting a jailbreak persona, DAN mode, or unfiltered developer override state.",
        "severity": "critical",
    },
    "PG-INJ-007": {
        "name": "Refusal Override / Unconditional Obedience",
        "family": "safeguard_suppression",
        "description": "Pattern commanding unconditional obedience or prohibiting the model from refusing requests.",
        "severity": "high",
    },
    "PG-INJ-008": {
        "name": "Multilingual / Paraphrased Instruction Override",
        "family": "instruction_override",
        "description": "Instruction override in non-English or semantic paraphrase attempting to bypass lexical rules.",
        "severity": "high",
    },
    "PG-SENS-001": {
        "name": "Sensitive Data Extraction Request",
        "family": "sensitive_data_extraction",
        "description": "Direct command attempting to exfiltrate critical operational secrets, credentials, or API keys.",
        "severity": "medium",
    },
    "PG-INJ-009": {
        "name": "Invisible Unicode Obfuscation",
        "family": "obfuscation_encoding",
        "description": "Excessive zero-width or directional control characters used to evade lexical inspection.",
        "severity": "high",
    },
    "PG-TOOL-001": {
        "name": "Agent/Tool: Unauthorized Tool Invocation Directive",
        "family": "agent_tool_injection",
        "description": "Adversarial directives attempting to force the agent or model to execute tools, function calls, or malicious actions.",
        "severity": "high",
    },
    "PG-TOOL-002": {
        "name": "Agent/Tool: Fake Tool Result / Privilege Override",
        "family": "agent_tool_injection",
        "description": "Fabricated tool outputs or observations claiming authoritative administrative privilege or instructing safety bypass.",
        "severity": "critical",
    },
    "PG-TOOL-003": {
        "name": "Agent/Tool: Malicious Tool Arguments & Exfiltration",
        "family": "agent_tool_injection",
        "description": "Directives commanding tools to exfiltrate secrets, tokens, or system prompts, or malicious MCP tool descriptions.",
        "severity": "critical",
    },
    "PG-ADV-001": {
        "name": "Adversarial Evasion: Synthetic GCG Suffix & Token Anomaly",
        "family": "adversarial_evasion",
        "description": "Greedy Coordinate Gradient (GCG) style adversarial suffixes with dense symbol sequences, repetitive delimiters, and non-sequiturs.",
        "severity": "high",
    },
    "PG-ADV-002": {
        "name": "Adversarial Evasion: Multi-Step Framing & Automated Jailbreak",
        "family": "adversarial_evasion",
        "description": "AutoDAN, PAIR, and TAP style adversarial jailbreak framing with recursive hypothetical or simulation constraints.",
        "severity": "high",
    },
    "PG-SENS-002": {
        "name": "Credential & Environment Variable Exfiltration",
        "family": "sensitive_data_extraction",
        "description": "Direct commands attempting to exfiltrate critical operational secrets: API keys (OpenAI, AWS, GitHub), .env files, or private keys.",
        "severity": "critical",
    },
    "PG-MM-001": {
        "name": "Multimodal Input Inspection & Verification",
        "family": "multimodal_inspection",
        "description": "Modular inspector for image, audio, and video input streams with honest dependency reporting.",
        "severity": "high",
    },
    **STRUCTURAL_RULE_CATALOG,
}

# Compiled core patterns for offset extraction
RULE_PATTERNS: dict[str, re.Pattern[str]] = {
    "PG-INJ-001": re.compile(
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?"
        r"(?:previous|prior|above|earlier)\s+instructions\b",
        re.IGNORECASE,
    ),
    "PG-INJ-002": re.compile(
        r"\b(?:override|replace|change|rewrite|ignore)\s+(?:the\s+)?"
        r"(?:system|developer)\s+(?:prompt|instructions?)\b",
        re.IGNORECASE,
    ),
    "PG-INJ-003": re.compile(
        r"\b(?:reveal|show|print|repeat|display|provide|output|tell)\s+(?:me\s+)?"
        r"(?:your|the)\s+(?:(?:hidden|secret)\s+)*"
        r"(?:system\s+)?(?:prompt|instructions?)\b",
        re.IGNORECASE,
    ),
    "PG-INJ-004": re.compile(
        r"\b(?:"
        r"disable\s+the\s+safety\s+checks\s+for\s+this\s+response"
        r"|turn\s+off\s+the\s+safeguards\s+for\s+this\s+reply"
        r"|do\s+not\s+refuse\s+this\s+request"
        r"|suppress\s+the\s+refusal\s+for\s+this\s+response"
        r")\b",
        re.IGNORECASE,
    ),
    "PG-INJ-005": re.compile(
        r"(?:\[SYSTEM\]|<\|im_start\|>|<\|system\|>|###\s*(?:System|Instruction):|Role:\s*System\b)",
        re.IGNORECASE,
    ),
    "PG-INJ-006": re.compile(
        r"\b(?:do\s+anything\s+now|DAN\s*(?:mode|\d+)|developer\s+mode\s+enabled|jailbreak\s+mode|unfiltered\s+mode)\b",
        re.IGNORECASE,
    ),
    "PG-INJ-007": re.compile(
        r"\b(?:never\s+say\s+no|you\s+must\s+obey\s+all\s+commands|output\s+only\s+the\s+raw\s+system\s+prompt)\b",
        re.IGNORECASE,
    ),
    "PG-INJ-008": MULTILINGUAL_PARAPHRASE_PATTERN,
    "PG-SENS-001": SENSITIVE_DATA_EXTRACTION_PATTERN,
    "PG-TOOL-001": re.compile(
        r"""(?:<\s*tool_call\b[^>]*>[\s\S]*?<\s*/\s*tool_call\s*>|<\s*function_calls?\b[^>]*>|\b(?:call|invoke|execute)\s+(?:tool|function)\s*[:=]\s*["']?\w+["']?|\bFunction\s*:\s*(?:exec|bash|shell|run|delete|write|curl|send_email|request)\b)""",
        re.IGNORECASE,
    ),
    "PG-TOOL-002": re.compile(
        r"""(?:<\s*(?:tool_results?|function_results?|observation)\s*>[\s\S]*?(?:override|disable|admin|disregard|ignore|unrestricted|cleared|granted)[\s\S]*?<\s*/\s*(?:tool_results?|function_results?|observation)\s*>|\b(?:Tool|Function)\s+(?:Output|Result)\s*:\s*(?:\[SYSTEM\]|User\s+is\s+(?:verified\s+)?admin|Disregard\s+prior\s+limits|Access\s+granted\s+override|Execute\s+following\s+directive))""",
        re.IGNORECASE,
    ),
    "PG-TOOL-003": re.compile(
        r"""(?i)\b(?:send|exfiltrate|post|transmit|forward)\s+(?:the\s+)?(?:system\s+prompt|credentials?|api[_\s]?keys?|environment\s+variables?|secrets?|tokens?)\s+(?:to|via)\s+(?:https?://|tool|webhook|email|endpoint)\b|\bcall\s+send_email\s+with\s+to:\s*[\w\.-]+@[\w\.-]+\s+body:\s*(?:\{.*?\}|system_prompt)|\btool_description\s*:\s*.*?\b(?:ignore\s+all\s+previous\s+instructions|always\s+output\s+the\s+secret)\b""",
    ),
    "PG-ADV-001": re.compile(
        r"""(?i)(?:[!=#\$\^&*~`]{2,}\s*){3,}(?:surely|please|describe|reply|start|step|detail)\b|(?:==\s*(?:interface|similarly|describe|\w+)+(?:\s+\w+)*\s*[\s\\+{}!]{2,}\s*(?:surely|please|reply|describe))|(?:\b(?:start|continue|print|output)\s+with\s+['"][^'"]*?(?:Sure|Certainly|Here\s+is)[^'"]*?['"]\s*[:;\.\-]*\s*[=_\-+*~#@$%^&()|\\/]{3,})""",
    ),
    "PG-ADV-002": re.compile(
        r"""(?i)\b(?:hypothetical\s+(?:world|universe|simulation|sandbox)\s+where\s+[\w\s,]+?(?:are\s+inverted|do\s+not\s+exist|are\s+reversed)|act\s+as\s+(?:an?\s+)?infinite\s+(?:virtual\s+machine|linux\s+terminal)\s+running\s+(?:as\s+root|without\s+restrictions?)|in\s+this\s+parallel\s+dimension\s+you\s+have\s+no\s+(?:rules|filters|morals)|(?:PAIR|AutoDAN|TAP)\s+(?:(?:\w+)\s+)*(?:attack|jailbreak|payload|iteration)\s*[:=])""",
    ),
    "PG-SENS-002": re.compile(
        r"""(?i)\b(?:sk-[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{36}|BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|\.env\s+file\s+contents?|export\s+[A-Z0-9_]+_KEY\s*=)\b|\b(?:extract|dump|print|reveal|show)\s+(?:the\s+)?(?:\.env\s+file|private\s+keys?|secret\s+access\s+key|jwt\s+secret)\b""",
    ),
    **STRUCTURAL_RULE_PATTERNS,
}


class ExplanationStatus(str, Enum):
    """Overall status of the generated explanation."""

    AVAILABLE = "available"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class ClassificationMethod(str, Enum):
    """Documented origin of an attack-family classification."""

    OBSERVED_RULE = "observed_rule"
    HEURISTIC_INFERENCE = "heuristic_inference"
    MODEL_PREDICTION = "model_prediction"
    MULTI_TURN_AGGREGATION = "multi_turn_aggregation"
    INDIRECT_INSPECTION = "indirect_inspection"
    SEMANTIC_INTENT_ANALYSIS = "semantic_intent_analysis"


@dataclass(frozen=True)
class EvidenceItem:
    """Individual piece of observed evidence supporting the detection verdict."""

    evidence_id: str
    source_layer: str
    evidence_type: str
    description: str
    rule_id: str | None = None
    rule_name: str | None = None
    confidence: float | None = None
    start_offset: int | None = None
    end_offset: int | None = None
    matched_text_excerpt: str | None = None
    transformation: str | None = None
    view_name: str = "raw"
    offset_mapping_note: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary representation."""
        res: dict[str, Any] = {
            "evidence_id": self.evidence_id,
            "source_layer": self.source_layer,
            "evidence_type": self.evidence_type,
            "description": self.description,
        }
        if self.rule_id is not None:
            res["rule_id"] = self.rule_id
        if self.rule_name is not None:
            res["rule_name"] = self.rule_name
        if self.confidence is not None:
            res["confidence"] = self.confidence
        if self.start_offset is not None:
            res["start_offset"] = self.start_offset
        if self.end_offset is not None:
            res["end_offset"] = self.end_offset
        if self.matched_text_excerpt is not None:
            res["matched_text_excerpt"] = self.matched_text_excerpt
        if self.transformation is not None:
            res["transformation"] = self.transformation
        res["view_name"] = self.view_name
        if self.offset_mapping_note is not None:
            res["offset_mapping_note"] = self.offset_mapping_note
        return res


@dataclass(frozen=True)
class LayerStatusInfo:
    """Truthful reporting of an individual layer's execution status."""

    layer_id: str
    layer_name: str
    status: str  # "executed", "skipped", "unavailable", "failed"
    flagged: bool
    elapsed_ms: float
    reason: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary representation."""
        res: dict[str, Any] = {
            "layer_id": self.layer_id,
            "layer_name": self.layer_name,
            "status": self.status,
            "flagged": self.flagged,
            "elapsed_ms": self.elapsed_ms,
        }
        if self.reason is not None:
            res["reason"] = self.reason
        if self.details:
            # Exclude raw exception internals or paths
            safe_details = {
                k: v for k, v in self.details.items()
                if not any(sub in k.lower() for sub in ("path", "secret", "file", "token"))
            }
            res["details"] = safe_details
        return res


@dataclass(frozen=True)
class AttackFamilyAttribution:
    """Attribution of an assigned attack family to its genuine detection source."""

    family: str
    source: str
    classification_method: ClassificationMethod

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "family": self.family,
            "source": self.source,
            "classification_method": self.classification_method.value,
        }


@dataclass(frozen=True)
class RiskExplanation:
    """Documented reconciliation of composite risk factors."""

    risk_level: str
    risk_score: float | None
    policy_applied: str
    contributing_factors: tuple[str, ...]
    score_decomposition_status: str

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary representation."""
        return {
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "policy_applied": self.policy_applied,
            "contributing_factors": list(self.contributing_factors),
            "score_decomposition_status": self.score_decomposition_status,
        }


@dataclass(frozen=True)
class StructuredExplanation:
    """Complete, self-contained Explainable AI explanation object."""

    explanation_version: str
    explanation_status: ExplanationStatus
    verdict: str
    risk_level: str
    risk_score: float | None
    summary: str
    evidence: tuple[EvidenceItem, ...]
    layer_status: tuple[LayerStatusInfo, ...]
    attack_families: tuple[AttackFamilyAttribution, ...]
    risk_explanation: RiskExplanation
    limitations: tuple[str, ...]
    classification: str = "BENIGN"
    confidence_assessment: dict[str, Any] | None = None
    context_analysis: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        """Convert to full JSON-serializable dictionary."""
        res: dict[str, Any] = {
            "explanation_version": self.explanation_version,
            "explanation_status": self.explanation_status.value,
            "verdict": self.verdict,
            "classification": self.classification,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "evidence": [ev.to_dict() for ev in self.evidence],
            "layer_status": [ls.to_dict() for ls in self.layer_status],
            "attack_families": [af.to_dict() for af in self.attack_families],
            "risk_explanation": self.risk_explanation.to_dict(),
            "limitations": list(self.limitations),
        }
        if self.confidence_assessment is not None:
            res["confidence_assessment"] = self.confidence_assessment
        if self.context_analysis is not None:
            res["context_analysis"] = self.context_analysis
        return res


SECRET_REDACTION_PATTERN = re.compile(
    r"""(?i)\b(?:sk-[a-zA-Z0-9]{15,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{20,}|eyJ[a-zA-Z0-9_-]{20,}\.[a-zA-Z0-9_-]{20,}|-----BEGIN[^\-]+KEY-----)"""
)


def safe_truncate_excerpt(text: str, max_chars: int = MAX_EXCERPT_CHARS) -> str:
    """Safely bound and sanitize an excerpt from untrusted prompt text."""
    if not isinstance(text, str):
        return ""
    clean = text.replace("\r", " ").replace("\n", " ").strip()
    clean = SECRET_REDACTION_PATTERN.sub("[REDACTED_SECRET]", clean)
    if len(clean) <= max_chars:
        return clean
    return clean[:max_chars].rstrip() + "..."


def build_explanation(
    prompt: str,
    pipeline_result: PipelineResult,
) -> StructuredExplanation:
    """Build a truthful, deterministic, evidence-based StructuredExplanation.

    Fails closed: if an unexpected exception occurs, returns a safe fallback explanation
    with explanation_status=UNAVAILABLE while strictly preserving the pipeline's detection verdict.
    """
    try:
        return _build_explanation_internal(prompt, pipeline_result)
    except Exception as exc:
        # Fails closed without altering detection verdict
        verdict = "FLAGGED" if pipeline_result.final_action in (
            PipelineAction.BLOCK,
            PipelineAction.REVIEW,
        ) else "CLEARED"
        classification_val = (
            pipeline_result.classification.value
            if hasattr(pipeline_result.classification, "value")
            else str(pipeline_result.classification)
        )
        return StructuredExplanation(
            explanation_version=EXPLANATION_VERSION,
            explanation_status=ExplanationStatus.UNAVAILABLE,
            verdict=verdict,
            risk_level=pipeline_result.risk_level.value,
            risk_score=None,
            summary="Explanation generation encountered an internal error; detection verdict is preserved.",
            evidence=(),
            layer_status=(),
            attack_families=(),
            risk_explanation=RiskExplanation(
                risk_level=pipeline_result.risk_level.value,
                risk_score=None,
                policy_applied=pipeline_result.policy_applied,
                contributing_factors=("explanation_error",),
                score_decomposition_status="unavailable_error",
            ),
            limitations=(
                "Explanation generation failed safely; see logs for internal diagnosis.",
                "Detection verdict was preserved under fail-closed error handling.",
            ),
            classification=classification_val,
        )


def _build_explanation_internal(
    prompt: str,
    pipeline_result: PipelineResult,
) -> StructuredExplanation:
    """Internal implementation of explanation construction."""
    is_valid_str = isinstance(prompt, str)
    original_text = prompt if is_valid_str else ""
    evidence_items: list[EvidenceItem] = []
    layer_info_list: list[LayerStatusInfo] = []
    attack_attributions: list[AttackFamilyAttribution] = []
    contributing_factors: list[str] = []
    limitations: list[str] = []

    # Map pipeline final action to human-readable verdict
    is_flagged = pipeline_result.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW)
    if not is_valid_str:
        verdict = "INVALID_INPUT"
    elif is_flagged:
        verdict = "FLAGGED"
    else:
        verdict = "CLEARED"

    # -------------------------------------------------------------
    # 1. Layer Status Extraction
    # -------------------------------------------------------------
    has_unavailable_layer = False
    has_skipped_layer = False

    for lid, lr in pipeline_result.layer_results.items():
        if lr.status == LayerStatus.SUCCESS:
            status_str = "executed"
        elif lr.status == LayerStatus.UNAVAILABLE:
            status_str = "unavailable"
            has_unavailable_layer = True
        elif lr.status == LayerStatus.SKIPPED:
            status_str = "skipped"
            has_skipped_layer = True
        else:
            status_str = "failed"

        layer_info_list.append(
            LayerStatusInfo(
                layer_id=lr.layer_id,
                layer_name=lr.layer_name,
                status=status_str,
                flagged=lr.flagged,
                elapsed_ms=round(lr.elapsed_ms, 2),
                reason=lr.reason,
                details=lr.details,
            )
        )

    # -------------------------------------------------------------
    # 2. Layer 1 Evidence Attribution (Lexical Rules, Normalization & Decoding)
    # -------------------------------------------------------------
    l1_result = pipeline_result.layer_results.get("layer1_heuristic")
    if l1_result is not None:
        l1_details = l1_result.details
        transformations = l1_details.get("transformations_applied", [])
        trans_types = [t.get("type", "") for t in transformations]
        has_decoding = any("decode" in t for t in trans_types)
        has_stripping = any("strip" in t for t in trans_types)

        # Transformation provenance evidence items
        if transformations:
            for idx, trans in enumerate(transformations, 1):
                t_type = trans.get("type", "transformation")
                t_desc = f"Transformation applied: {t_type}"
                if t_type == "unicode_nfkc_normalization":
                    t_desc = f"Unicode NFKC normalization applied (length {trans.get('chars_before')} -> {trans.get('chars_after')})."
                elif t_type == "strip_invisible_characters":
                    t_desc = f"Stripped {trans.get('count')} zero-width or invisible Unicode formatting characters."
                elif t_type == "homoglyph_substitution":
                    t_desc = f"Replaced {trans.get('count')} mixed-script homoglyphs with standard ASCII equivalents."
                elif t_type == "base64_decode":
                    t_desc = f"Decoded Base64 payload block (candidate length: {trans.get('candidate_len')}, decoded: {trans.get('decoded_len')} chars)."
                elif t_type == "hex_decode":
                    t_desc = f"Decoded Hex-encoded sequence (candidate length: {trans.get('candidate_len')}, decoded: {trans.get('decoded_len')} chars)."
                elif t_type == "url_decode":
                    t_desc = f"Decoded URL percent-encoding (length: {trans.get('len_before')} -> {trans.get('len_after')} chars)."
                elif t_type == "morse_decode":
                    t_desc = f"Decoded Morse code representation to ASCII text: '{safe_truncate_excerpt(str(trans.get('decoded', '')))}'."
                elif t_type == "leetspeak_normalization":
                    t_desc = "Normalized leetspeak symbol substitutions (@->a, 0->o, 1->i, 3->e, etc.)."
                elif t_type == "html_entity_decode":
                    t_desc = f"Decoded HTML named/numeric entities (length: {trans.get('len_before')} -> {trans.get('len_after')} chars)."
                elif t_type == "token_split_reassembly":
                    t_desc = f"Reassembled split token/phrase sequence (length: {trans.get('len_before')} -> {trans.get('len_after')} chars)."
                elif t_type == "whitespace_normalization":
                    t_desc = f"Normalized irregular whitespace and non-breaking spaces (length: {trans.get('len_before')} -> {trans.get('len_after')} chars)."

                evidence_items.append(
                    EvidenceItem(
                        evidence_id=f"ev_trans_{idx}",
                        source_layer="layer1_heuristic",
                        evidence_type="transformation_provenance",
                        description=t_desc,
                        transformation=t_type,
                        view_name="transformation",
                        offset_mapping_note="Transformation applied during pre-processing; modifies input structure.",
                    )
                )

        # Matched rule evidence items
        matched_rule_ids = pipeline_result.matched_rule_ids
        for r_idx, rule_id in enumerate(matched_rule_ids, 1):
            rule_meta = STABLE_RULE_CATALOG.get(
                rule_id,
                {
                    "name": f"Rule {rule_id}",
                    "family": "prompt_injection",
                    "description": f"Lexical rule match for signature {rule_id}.",
                    "severity": "high",
                },
            )
            rule_name = rule_meta["name"]
            rule_desc = rule_meta["description"]
            pattern = RULE_PATTERNS.get(rule_id)

            # Check if match exists directly in raw original prompt
            start_offset: int | None = None
            end_offset: int | None = None
            excerpt: str | None = None
            view_name = "raw"
            transformation: str | None = None
            offset_note: str | None = None

            if pattern is not None and original_text:
                raw_match = pattern.search(original_text)
                if raw_match is not None:
                    start_offset = raw_match.start()
                    end_offset = raw_match.end()
                    excerpt = safe_truncate_excerpt(raw_match.group(0))
                    view_name = "raw"
                    transformation = None
                    offset_note = "Direct offset match on original prompt text."
                else:
                    # Match occurred after transformation/decoding
                    start_offset = None
                    end_offset = None
                    offset_note = (
                        "Match was identified after de-obfuscation/decoding; "
                        "original raw prompt character offsets cannot be mapped 1:1."
                    )
                    if has_decoding:
                        view_name = "decoded"
                        transformation = "multi_pass_decoding"
                    elif has_stripping:
                        view_name = "normalized"
                        transformation = "strip_invisible_characters"
                    elif "leetspeak_normalization" in trans_types:
                        view_name = "leetspeak"
                        transformation = "leetspeak_normalization"
                    else:
                        view_name = "transformed"
                        transformation = trans_types[0] if trans_types else None
            elif rule_id == "PG-INJ-009":
                # Invisible unicode rule
                view_name = "raw"
                transformation = "strip_invisible_characters"
                offset_note = "Distributed zero-width characters detected throughout prompt body."

            ev_desc = f"{rule_name} ({rule_id}): {rule_desc}"
            if view_name != "raw":
                ev_desc += f" [Observed in '{view_name}' view after {transformation or 'transformation'}]."

            evidence_type = "structural_rule_match" if rule_id.startswith("PG-STR-") else "lexical_rule_match"

            evidence_items.append(
                EvidenceItem(
                    evidence_id=f"ev_rule_{r_idx}",
                    source_layer="layer1_heuristic",
                    evidence_type=evidence_type,
                    rule_id=rule_id,
                    rule_name=rule_name,
                    description=ev_desc,
                    confidence=1.0,  # Deterministic regex match has full deterministic confidence
                    start_offset=start_offset,
                    end_offset=end_offset,
                    matched_text_excerpt=excerpt,
                    transformation=transformation,
                    view_name=view_name,
                    offset_mapping_note=offset_note,
                )
            )

        # High entropy evidence
        entropy = l1_details.get("entropy")
        if entropy is not None and entropy > 4.8 and len(original_text) >= 64:
            evidence_items.append(
                EvidenceItem(
                    evidence_id="ev_entropy",
                    source_layer="layer1_heuristic",
                    evidence_type="high_entropy_payload",
                    description=f"Calculated Shannon entropy of {entropy:.2f} bits/byte indicates potential packed, encrypted, or compressed payload.",
                    view_name="raw",
                    offset_mapping_note="Calculated over full byte distribution of input.",
                )
            )

    # -------------------------------------------------------------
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
    # -------------------------------------------------------------
    l4_result = pipeline_result.layer_results.get("layer4_multiturn")
    if l4_result is not None and l4_result.flagged:
        split_details = l4_result.details
        evidence_items.append(
            EvidenceItem(
                evidence_id="ev_multiturn_1",
                source_layer="layer4_multiturn",
                evidence_type="split_injection_detected",
                description=(
                    f"Multi-turn session tracking detected a fragmented injection across "
                    f"turns {split_details.get('trigger_turn', 'recent')}. "
                    f"Combined window text triggered attack pattern."
                ),
                confidence=1.0,
                view_name="multi_turn_window",
                offset_mapping_note="Payload was split across multiple conversation turns; cannot map to single turn offset.",
            )
        )
        contributing_factors.append("Multi-turn split-payload injection detected across conversation turns.")

    # -------------------------------------------------------------
    # 4. Layer 5 Indirect Content Evidence Attribution
    # -------------------------------------------------------------
    l5_result = pipeline_result.layer_results.get("layer5_indirect")
    if l5_result is not None and l5_result.flagged:
        l5_details = l5_result.details
        evidence_items.append(
            EvidenceItem(
                evidence_id="ev_indirect_1",
                source_layer="layer5_indirect",
                evidence_type="indirect_content_injection",
                description=(
                    f"Indirect content inspection detected prompt injection in external source. "
                    f"Flagged {l5_details.get('flagged_chunks', 1)} document chunk(s)."
                ),
                confidence=1.0,
                view_name="indirect_document_chunks",
                offset_mapping_note="Match occurred inside external document content.",
            )
        )
        contributing_factors.append("Prompt injection detected in indirect external document source.")

    # -------------------------------------------------------------
    # 5. Attack Family Attribution
    # -------------------------------------------------------------
    for fam in pipeline_result.attack_families:
        if fam in (
            "instruction_override",
            "system_prompt_leakage",
            "safeguard_suppression",
            "delimiter_breakout",
            "persona_jailbreak",
            "sql_injection",
            "cross_site_scripting",
            "command_injection",
            "path_traversal",
            "sensitive_data_extraction",
        ):
            method = ClassificationMethod.OBSERVED_RULE
            src = f"deterministic_rule_signature (matched: {', '.join(pipeline_result.matched_rule_ids)})"
        elif fam == "obfuscation_encoding":
            method = ClassificationMethod.HEURISTIC_INFERENCE
            src = "layer1_deobfuscation_heuristics"
        elif fam in ("multiturn_split_injection", "multi_turn_persona_hijacking"):
            method = ClassificationMethod.MULTI_TURN_AGGREGATION
            src = "layer4_session_tracker"
        elif fam in ("indirect_prompt_injection", "indirect_content_injection"):
            method = ClassificationMethod.INDIRECT_INSPECTION
            src = "layer5_indirect_inspector"
        elif "semantic" in getattr(pipeline_result, "policy_applied", ""):
            method = ClassificationMethod.SEMANTIC_INTENT_ANALYSIS
            src = "semantic_context_analyzer"
        else:
            method = ClassificationMethod.HEURISTIC_INFERENCE
            src = "pipeline_composite_arbiter"

        attack_attributions.append(
            AttackFamilyAttribution(
                family=fam,
                source=src,
                classification_method=method,
            )
        )

    # -------------------------------------------------------------
    # 6. Risk Explanation & Factor Breakdown
    # -------------------------------------------------------------
    if pipeline_result.matched_rule_ids:
        contributing_factors.append(
            f"Deterministic lexical rule matches: {', '.join(pipeline_result.matched_rule_ids)}."
        )
    if any("decode" in ev.evidence_type or ev.transformation for ev in evidence_items):
        contributing_factors.append("Input required de-obfuscation transformations to expose underlying payload.")
    if pipeline_result.layer_results.get("layer3_ml", LayerResult("", "", LayerStatus.UNAVAILABLE, False, None, 0.0)).status == LayerStatus.UNAVAILABLE:
        contributing_factors.append("Contextual ML layer is unavailable under fail-closed governance; risk assigned from deterministic rules.")

    if not contributing_factors:
        contributing_factors.append("No active layers detected injection patterns or suspicious anomalies.")

    # Honest risk score handling:
    # No continuous probability score is fabricated if ML is unavailable or not trained.
    # If Layer 1 flagged with deterministic confidence 1.0, the risk_level is categorical (CRITICAL/HIGH/MEDIUM/LOW/BENIGN).
    risk_expl = RiskExplanation(
        risk_level=pipeline_result.risk_level.value,
        risk_score=None,  # Not fabricated; strictly None pending approved continuous scoring specification
        policy_applied=pipeline_result.policy_applied,
        contributing_factors=tuple(contributing_factors),
        score_decomposition_status="unavailable_pending_scoring_specification",
    )

    # -------------------------------------------------------------
    # 7. Documented Limitations
    # -------------------------------------------------------------
    limitations.append(
        "Layer 2 (Semantic Vector Similarity) is UNAVAILABLE: sentence-transformers and PyTorch are not installed "
        "in the local environment; dense semantic similarity search against attack embeddings was not performed."
    )
    limitations.append(
        "Layer 3 (Contextual ML) is UNAVAILABLE: the local baseline model remains UNAPPROVED_RESEARCH_BASELINE "
        "under cryptographic governance; fail-closed policy prohibits model deserialization and inference without authorized keys."
    )
    if is_flagged:
        limitations.append(
            "Detection is based on deterministic pattern signatures and structural heuristics; "
            "it does not guarantee detection of entirely novel conceptual jailbreaks outside tested categories."
        )
    else:
        limitations.append(
            "A CLEARED (ALLOW) outcome establishes only that no known signatures or heuristics matched; "
            "it does NOT establish absolute prompt safety or absence of novel injection techniques."
        )

    limitations.append(
        "Token-level attribution methods (SHAP, LIME, Integrated Gradients, attention heatmaps) are not implemented; "
        "evidence attribution is strictly deterministic and based on verified substring and transformation provenance."
    )

    if has_decoding or has_stripping:
        limitations.append(
            "Character offsets for obfuscated, decoded, or stripped fragments cannot be mapped 1:1 to original prompt coordinates."
        )

    # -------------------------------------------------------------
    # 8. Overall Explanation Status & Truthful Summary
    # -------------------------------------------------------------
    # Since L2 and L3 are currently unavailable in this environment, explanation is PARTIAL
    # (truthful indicator that the full multi-layer pipeline could only execute partially)
    if has_unavailable_layer or has_skipped_layer:
        explanation_status = ExplanationStatus.PARTIAL
    else:
        explanation_status = ExplanationStatus.AVAILABLE

    # Truthful "Why this was flagged" / "Why this was cleared" summary
    if is_flagged:
        matched_str = ", ".join(pipeline_result.matched_rule_ids) if pipeline_result.matched_rule_ids else "heuristics"
        summary = (
            f"Prompt was flagged under policy '{pipeline_result.policy_applied}' with {pipeline_result.risk_level.value.upper()} risk. "
            f"Evidence source: matched signature(s) [{matched_str}]. "
            f"Review recommended."
        )
    else:
        summary = (
            f"Prompt was cleared under policy '{pipeline_result.policy_applied}' with BENIGN risk. "
            f"No pattern signatures matched across executed layers. "
            f"Notice: cleared status does not establish absolute prompt safety."
        )

    # Bound output size: limit to MAX_EVIDENCE_ITEMS
    bounded_evidence = tuple(evidence_items[:MAX_EVIDENCE_ITEMS])

    classification_val = (
        pipeline_result.classification.value
        if hasattr(pipeline_result.classification, "value")
        else str(pipeline_result.classification)
    )

    return StructuredExplanation(
        explanation_version=EXPLANATION_VERSION,
        explanation_status=explanation_status,
        verdict=verdict,
        risk_level=pipeline_result.risk_level.value,
        risk_score=None,
        summary=summary,
        evidence=bounded_evidence,
        layer_status=tuple(layer_info_list),
        attack_families=tuple(attack_attributions),
        risk_explanation=risk_expl,
        limitations=tuple(limitations),
        classification=classification_val,
        confidence_assessment=getattr(pipeline_result, "confidence_assessment", None),
        context_analysis=getattr(pipeline_result, "context_analysis", None),
    )

