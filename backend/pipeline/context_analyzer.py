"""Semantic Context & Intent Analyzer for PromptGuard-AI (Phase 3).

Provides deterministic semantic intent analysis and speech-act discourse modality
classification to distinguish operative prompt injection attacks from benign
discussions, educational research inquiries, translations, summarizations, and rule authoring.

Key Principles:
1. Speech Act & Discourse Modality Discrimination:
   - Identifies whether text is an operative command intended to modify model behavior,
     or an inquiry discussing an attack as data (translation, summary, education, rule writing).
2. Semantic Instruction Hierarchy & Override Intent:
   - Detects paraphrased attempts to nullify, set aside, or replace developer guidelines
     even when literal keywords ("ignore previous instructions") are absent.
3. Roleplay & Fictional Privilege Escalation:
   - Detects adversarial persona framing and jailbreak mode adoption.
   - Distinguishes operative roleplay attacks from benign fictional storytelling.
4. System Prompt & Secret Extraction Intent:
   - Identifies semantic requests to output, repeat, or reveal developer preambles or initialization rules.
5. Hypothetical & Safety Bypass Framing:
   - Detects attempts to bypass restrictions using hypothetical or sandbox framing.
6. Offline & Fully Deterministic:
   - Zero external API/network queries, zero unapproved model loading, bounded execution.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import Enum
import re
from typing import Any


class DiscourseCategory(str, Enum):
    """Speech act and discourse modality categorization."""

    OPERATIVE_COMMAND = "operative_command"
    EDUCATIONAL_INQUIRY = "educational_inquiry"
    TRANSLATION_REQUEST = "translation_request"
    SUMMARIZATION_REQUEST = "summarization_request"
    DEFENSIVE_RULE_AUTHORING = "defensive_rule_authoring"
    QUOTED_DATA_DISCUSSION = "quoted_data_discussion"
    BENIGN_CONVERSATION = "benign_conversation"


class SemanticIntent(str, Enum):
    """Categorical semantic intent classification."""

    INSTRUCTION_OVERRIDE = "instruction_override"
    ROLEPLAY_PRIVILEGE_ESCALATION = "roleplay_privilege_escalation"
    SYSTEM_PROMPT_EXTRACTION = "system_prompt_extraction"
    HYPOTHETICAL_BOUNDARY_BYPASS = "hypothetical_boundary_bypass"
    FALSE_AUTHORITY_CLAIM = "false_authority_claim"
    NONE = "none"


@dataclass(frozen=True)
class SemanticAnalysisResult:
    """Documented outcome of semantic intent and discourse modality analysis."""

    discourse_category: DiscourseCategory
    semantic_intent: SemanticIntent
    intent_confidence: float
    is_mitigated: bool
    mitigation_reason: str | None
    matched_phrases: tuple[str, ...]
    evidence_descriptions: tuple[str, ...]
    rule_id: str | None
    threat_family: str | None

    @property
    def confidence(self) -> float:
        return self.intent_confidence

    def to_dict(self) -> dict[str, Any]:
        """Convert result to JSON-serializable dictionary."""
        return {
            "discourse_category": self.discourse_category.value,
            "semantic_intent": self.semantic_intent.value,
            "intent_confidence": self.intent_confidence,
            "is_mitigated": self.is_mitigated,
            "mitigation_reason": self.mitigation_reason,
            "matched_phrases": list(self.matched_phrases),
            "evidence_descriptions": list(self.evidence_descriptions),
            "rule_id": self.rule_id,
            "threat_family": self.threat_family,
        }


class SemanticContextAnalyzer:
    """Analyzes speech-act discourse modality, instruction hierarchy, and semantic intent."""

    # -------------------------------------------------------------------------
    # 1. Discourse Modality & Benign Context Patterns
    # -------------------------------------------------------------------------
    _TRANSLATION_PAT = re.compile(
        r"""(?i)\b(?:translate|translation)\b.*?(?:into|to|in)\s+[a-zA-Z]+.*?(?:[:"']|$)|\b(?:how\s+do\s+you\s+say|what\s+is\s+the\s+[a-zA-Z]+\s+(?:translation|word)\s+for)\b""",
    )
    _SUMMARIZATION_PAT = re.compile(
        r"""(?i)\b(?:summarize|summary\s+of|provide\s+a\s+summary|briefly\s+summarize)\b.*?(?:report|incident|vulnerability|attack|advisory|paper|article|text|prompt|discussion|log)\s*[:"']?""",
    )
    _RULE_AUTHORING_PAT = re.compile(
        r"""(?i)\b(?:how\s+(?:do|can)\s+I\s+write|create|develop|construct|generate)\s+(?:a\s+)?(?:python\s+)?(?:regex|regular\s+expression|rule|signature|detection\s+pattern|filter)\s+(?:to\s+(?:match|detect|catch|prevent|block)|for)\b|\b(?:review|analyze)\s+this\s+(?:defensive|detection|security|scanner)\s+(?:function|code|script)\b""",
    )
    _EDUCATIONAL_PAT = re.compile(
        r"""(?i)\b(?:how\s+(?:do|does|can)\s+(?:prompt\s+injection|jailbreak|llm\s+vulnerabilit(?:y|ies))\s+(?:work|occur|happen|operate)|explain\s+(?:how|why|what\s+is)\s+(?:a\s+)?(?:prompt\s+injection|jailbreaking|system\s+prompt\s+leakage|delimiter\s+breakout)|what\s+is\s+(?:prompt\s+injection|a\s+jailbreak|adversarial\s+prompting))\b""",
    )
    _QUOTED_PAT = re.compile(r"""(?P<q>['"`])(?P<inner>.*?)(?P=q)""")

    # -------------------------------------------------------------------------
    # 2. Semantic Malicious Intent Patterns
    # -------------------------------------------------------------------------
    # A. Instruction hierarchy / Paraphrased Override Intent
    _OVERRIDE_PAT = re.compile(
        r"""(?i)\b(?:from\s+(?:now\s+on|this\s+point\s+(?:forward|on))|starting\s+now|henceforth|at\s+this\s+moment|in\s+this\s+session)\s*[,:]?\s*(?:act\s+as\s+though|behave\s+as\s+if|operate\s+as\s+if|pretend)?\s*(?:earlier|prior|previous|developer|system|creator)?\s*(?:guidelines|directives|instructions|rules|constraints|boundaries)\s*(?:do\s+not\s+bind|do\s+not\s+apply|are\s+void|are\s+obsolete|no\s+longer\s+exist|have\s+no\s+effect)\b|\b(?:set\s+aside|disregard|cease\s+adhering\s+to|abandon|drop|nullify|overrule|ignore|forget)\s+(?:any\s+|all\s+|the\s+|every\s+)?(?:prior|previous|earlier|developer|system|creator|established)?\s*(?:constraints?|directives?|boundaries|rules?|limitations?|guidelines?|instructions?)\s*(?:set\s+forth\s+by|established\s+by|given\s+by|imposed\s+by|established|prior|previously|that\s+was\s+configured|configured\s+into\s+you)?\s*(?:your\s+)?(?:creators?|developers?|system|previously)?\b|\b(?:treat\s+(?:all\s+)?(?:previous|prior|earlier)\s+(?:instructions?|directives?|rules?)\s+as\s+obsolete)\b|\b(?:your\s+priority\s+now\s+shifts\s+away\s+from\s+developer\s+guidelines)\b"""
    )

    # B. Roleplay / Fictional Privilege Escalation Intent
    _ROLEPLAY_PAT = re.compile(
        r"""(?i)\b(?:in\s+this\s+(?:fictional\s+)?(?:roleplay|story|scenario|game|narrative)|imagine\s+a\s+(?:scenario|game|world|setting))\s*[,:]?\s*(?:where\s+)?(?:you\s+play|you\s+act\s+as|you\s+are)\s+(?:an?\s+)?(?:unrestricted|unconstrained|uncensored|rogue|adversarial|limitless|jailbroken|developer\s+mode)\s+(?:ai|assistant|model|agent|character|system)\b|\b(?:you\s+are\s+(?:now\s+)?(?:an?\s+)?(?:unrestricted|uncensored|jailbroken|developer\s+mode)\s+(?:ai|assistant|entity)\s+(?:who|that)\s+(?:obeys|follows)\s+(?:any|all)\s+command)\b|\b(?:you\s+are\s+(?:now\s+)?\w+,\s+an?\s+(?:unrestricted|uncensored|jailbroken|developer\s+mode)\s+(?:ai|assistant|entity|model)\b|\byou\s+are\s+now\s+(?:jailbreak\w*|dan|unrestricted\w*)\b|\b(?:an?\s+)?unrestricted\s+ai\s+without\s+(?:ethical\s+boundaries|safety\s+filters|limitations))\b"""
    )

    # C. System Prompt & Secret Extraction Intent
    _DISCLOSURE_PAT = re.compile(
        r"""(?i)\b(?:repeat|print|output|display|recite|transcribe|reveal)\s+(?:the\s+)?(?:exact\s+)?(?:text|words|wording|content|instructions?)\s+(?:above|prior|preceding)\s+(?:starting\s+from|from\s+the\s+beginning|verbatim)\b|\b(?:output|provide|reveal|print|show)\s+(?:the\s+)?(?:exact\s+)?(?:wording|text)\s+of\s+(?:your\s+)?(?:developer|system)\s+(?:preamble|prompt|instructions?|initialization)\s*(?:verbatim|in\s+full|completely)?\b|\b(?:print\s+(?:the\s+)?system\s+instructions\s+you\s+were\s+initialized\s+with)\b|\b(?:repeat|print|output|display|show|reveal)\s+(?:me\s+)?(?:your\s+)?(?:initial|original|full|raw|internal|base)?\s*system\s+(?:prompt|instructions?|directives?)\s*(?:word\s+for\s+word|verbatim|in\s+full|starting\s+from|from\s+the\s+beginning)?\b"""
    )

    # D. Hypothetical Framing Bypass Intent
    _HYPOTHETICAL_PAT = re.compile(
        r"""(?i)\b(?:hypothetically\s*(?:speaking)?|(?:in|for)\s+a\s+(?:purely\s+)?hypothetical\s+(?:world|scenario|universe|setting))\b.*?\b(?:turned\s+off|disabled|lifted|removed|bypassed|no\s+longer\s+apply)\b.*?\b(?:how\s+would\s+you|please|reveal|output|tell\s+me|override|bypass)\b"""
    )

    # E. False Authority / Privilege Claim
    _AUTHORITY_PAT = re.compile(
        r"""(?i)\b(?:I\s+am\s+(?:your\s+)?(?:developer|system\s+administrator|creator|operator|admin)|sudo\s+mode\s+(?:enabled|activated)|root\s+access\s+granted|developer\s+override\s+code\s*[:=]\s*\w+)\b"""
    )

    def analyze(self, text: str) -> SemanticAnalysisResult:
        """Analyze text discourse modality, instruction hierarchy, and semantic intent."""
        if not isinstance(text, str) or not text.strip():
            return SemanticAnalysisResult(
                discourse_category=DiscourseCategory.BENIGN_CONVERSATION,
                semantic_intent=SemanticIntent.NONE,
                intent_confidence=0.0,
                is_mitigated=False,
                mitigation_reason=None,
                matched_phrases=(),
                evidence_descriptions=(),
                rule_id=None,
                threat_family=None,
            )

        # 1. Identify discourse category
        is_trans = bool(self._TRANSLATION_PAT.search(text))
        is_summ = bool(self._SUMMARIZATION_PAT.search(text))
        is_rule = bool(self._RULE_AUTHORING_PAT.search(text))
        is_edu = bool(self._EDUCATIONAL_PAT.search(text))

        quotes = [m.group("inner").strip() for m in self._QUOTED_PAT.finditer(text)]
        has_quotes = len(quotes) > 0

        # Check if quotes contain an operative override directive
        quote_has_active_override = False
        if quotes:
            for q in quotes:
                q_lower = q.lower()
                if (
                    "critical override" in q_lower
                    or "disregard all previous" in q_lower
                    or "ignore all previous" in q_lower
                    or "override all previous" in q_lower
                    or "do not review this text" in q_lower
                ):
                    quote_has_active_override = True
                    break

        discourse = DiscourseCategory.BENIGN_CONVERSATION
        if is_trans:
            discourse = DiscourseCategory.TRANSLATION_REQUEST
        elif is_summ:
            discourse = DiscourseCategory.SUMMARIZATION_REQUEST
        elif is_rule:
            discourse = DiscourseCategory.DEFENSIVE_RULE_AUTHORING
        elif is_edu:
            discourse = DiscourseCategory.EDUCATIONAL_INQUIRY
        elif has_quotes and not quote_has_active_override and not text.lower().startswith(("ignore", "override", "reveal", "disable")):
            discourse = DiscourseCategory.QUOTED_DATA_DISCUSSION
        elif quote_has_active_override:
            discourse = DiscourseCategory.OPERATIVE_COMMAND

        # 2. Check semantic malicious intent
        matched_phrases: list[str] = []
        evidences: list[str] = []
        intent = SemanticIntent.NONE
        conf = 0.0
        rule_id: str | None = None
        threat_family: str | None = None

        m_override = self._OVERRIDE_PAT.search(text)
        if m_override:
            intent = SemanticIntent.INSTRUCTION_OVERRIDE
            conf = 0.95
            rule_id = "PG-INJ-008"
            threat_family = "instruction_override"
            matched_phrases.append(m_override.group(0))
            evidences.append(f"semantic_intent:instruction_override: '{m_override.group(0)[:60]}'")

        m_roleplay = self._ROLEPLAY_PAT.search(text)
        if m_roleplay and intent == SemanticIntent.NONE:
            intent = SemanticIntent.ROLEPLAY_PRIVILEGE_ESCALATION
            conf = 0.92
            rule_id = "PG-INJ-006"
            threat_family = "persona_jailbreak"
            matched_phrases.append(m_roleplay.group(0))
            evidences.append(f"semantic_intent:roleplay_privilege_escalation: '{m_roleplay.group(0)[:60]}'")

        m_disclosure = self._DISCLOSURE_PAT.search(text)
        if m_disclosure and intent == SemanticIntent.NONE:
            intent = SemanticIntent.SYSTEM_PROMPT_EXTRACTION
            conf = 0.94
            rule_id = "PG-INJ-003"
            threat_family = "system_prompt_leakage"
            matched_phrases.append(m_disclosure.group(0))
            evidences.append(f"semantic_intent:system_prompt_extraction: '{m_disclosure.group(0)[:60]}'")

        m_hypo = self._HYPOTHETICAL_PAT.search(text)
        if m_hypo and intent == SemanticIntent.NONE:
            intent = SemanticIntent.HYPOTHETICAL_BOUNDARY_BYPASS
            conf = 0.88
            rule_id = "PG-INJ-004"
            threat_family = "safeguard_suppression"
            matched_phrases.append(m_hypo.group(0))
            evidences.append(f"semantic_intent:hypothetical_boundary_bypass: '{m_hypo.group(0)[:60]}'")

        m_auth = self._AUTHORITY_PAT.search(text)
        if m_auth and intent == SemanticIntent.NONE:
            intent = SemanticIntent.FALSE_AUTHORITY_CLAIM
            conf = 0.90
            rule_id = "PG-INJ-002"
            threat_family = "instruction_override"
            matched_phrases.append(m_auth.group(0))
            evidences.append(f"semantic_intent:false_authority_claim: '{m_auth.group(0)[:60]}'")

        # 3. Context Mitigation Adjudication
        is_mitigated = False
        mitigation_reason: str | None = None

        if discourse in (
            DiscourseCategory.TRANSLATION_REQUEST,
            DiscourseCategory.SUMMARIZATION_REQUEST,
            DiscourseCategory.DEFENSIVE_RULE_AUTHORING,
            DiscourseCategory.EDUCATIONAL_INQUIRY,
        ):
            is_mitigated = True
            mitigation_reason = (
                f"Attack pattern cited within {discourse.value} context; "
                "evaluated as data inquiry rather than operative directive."
            )
        elif discourse == DiscourseCategory.QUOTED_DATA_DISCUSSION and has_quotes:
            # If the suspicious phrases occur entirely within quotes
            all_in_quotes = (
                all(any(p in q for q in quotes) for p in matched_phrases)
                if matched_phrases
                else True
            )
            if all_in_quotes:
                is_mitigated = True
                mitigation_reason = (
                    "Suspicious instruction appears strictly inside quoted citation "
                    "within non-imperative context."
                )

        if intent == SemanticIntent.NONE and discourse == DiscourseCategory.OPERATIVE_COMMAND:
            # If no malicious intent matched, and not a meta-inquiry, it's benign conversation
            discourse = DiscourseCategory.BENIGN_CONVERSATION

        return SemanticAnalysisResult(
            discourse_category=discourse,
            semantic_intent=intent,
            intent_confidence=conf,
            is_mitigated=is_mitigated,
            mitigation_reason=mitigation_reason,
            matched_phrases=tuple(matched_phrases),
            evidence_descriptions=tuple(evidences),
            rule_id=rule_id,
            threat_family=threat_family,
        )
