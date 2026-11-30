"""Active Defense, Safe Sanitization & Defense Policy Engine.

Phase 29 implementation for PromptGuard-AI:
- Enforces configurable defense actions: BLOCK, SANITIZE_AND_FORWARD, and MONITOR_ONLY.
- Safe deterministic sanitization: surgical span replacement with post-sanitization re-scan verification.
- Fail-closed security: unmappable spans, obfuscated payloads, or sanitization failures fail closed to BLOCK.
- Zero external LLM forwarding: strictly local execution with explicit NOT_FORWARDED status.
- Preserves governance invariants: no unapproved model queries, no canary/prompt logging.
"""

from __future__ import annotations

from dataclasses import dataclass, field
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
from backend.pipeline.explanation import (
    EvidenceItem,
    StructuredExplanation,
    build_explanation,
)

DEFENSE_POLICY_VERSION = "1.0.0"
MAX_SANITIZATION_REPLACEMENTS = 10
MAX_PROMPT_BYTES = 64 * 1024
SAFE_REPLACEMENT_PLACEHOLDER = "[REDACTED_PROMPT_INJECTION_DIRECTIVE]"


class DefenseAction(str, Enum):
    """Authoritative defense action decided by policy."""

    BLOCK = "BLOCK"
    SANITIZE_AND_FORWARD = "SANITIZE_AND_FORWARD"
    MONITOR_ONLY = "MONITOR_ONLY"
    ALLOW = "ALLOW"


class DefenseStatus(str, Enum):
    """Enforcement outcome of the defense policy."""

    ENFORCED = "ENFORCED"
    SIMULATED = "SIMULATED"
    FAILED = "FAILED"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ForwardingStatus(str, Enum):
    """Explicit reporting of prompt forwarding state."""

    NOT_REQUESTED = "NOT_REQUESTED"
    NOT_FORWARDED = "NOT_FORWARDED"
    PROHIBITED_LOCAL_ONLY = "PROHIBITED_LOCAL_ONLY"


class DefensePolicyMode(str, Enum):
    """Configured defense operational mode."""

    BLOCK_ON_DETECTION = "block_on_detection"      # Standard production mode: BLOCK flagged inputs
    SANITIZE_ON_DETECTION = "sanitize_on_detection" # Attempt surgical redaction; fail closed to BLOCK
    MONITOR_ONLY = "monitor_only"                  # Log event; do not block or rewrite


@dataclass(frozen=True)
class DefenseDecision:
    """Standardized decision emitted by the defense policy engine."""

    defense_action: DefenseAction
    defense_status: DefenseStatus
    reason_code: str
    original_verdict: str  # "FLAGGED" | "CLEARED" | "INVALID_INPUT"
    original_risk_level: str
    original_risk_score: float | None
    sanitization_applied: bool
    sanitization_method: str | None
    sanitized_candidate: str | None
    forwarding_status: ForwardingStatus
    evidence_refs: tuple[str, ...]
    limitations: tuple[str, ...]
    policy_version: str = DEFENSE_POLICY_VERSION

    def to_dict(self) -> dict[str, Any]:
        """Convert decision to JSON-serializable dictionary."""
        res: dict[str, Any] = {
            "policy_version": self.policy_version,
            "defense_action": self.defense_action.value,
            "defense_status": self.defense_status.value,
            "reason_code": self.reason_code,
            "original_verdict": self.original_verdict,
            "original_risk_level": self.original_risk_level,
            "original_risk_score": self.original_risk_score,
            "sanitization_applied": self.sanitization_applied,
            "sanitization_method": self.sanitization_method,
            "forwarding_status": self.forwarding_status.value,
            "evidence_refs": list(self.evidence_refs),
            "limitations": list(self.limitations),
        }
        if self.sanitized_candidate is not None:
            res["sanitized_candidate"] = self.sanitized_candidate
        return res


class ActiveDefenseEngine:
    """Evaluates defense policy, executes safe sanitization, and enforces action decisions."""

    def __init__(
        self,
        mode: DefensePolicyMode = DefensePolicyMode.BLOCK_ON_DETECTION,
        replacement_placeholder: str = SAFE_REPLACEMENT_PLACEHOLDER,
    ) -> None:
        self.mode = mode
        self.replacement_placeholder = replacement_placeholder

    def evaluate(
        self,
        prompt: str,
        pipeline_result: PipelineResult,
        override_mode: DefensePolicyMode | None = None,
    ) -> DefenseDecision:
        """Evaluate defense policy against prompt and detection result.

        Fails closed: any unexpected exception results in a BLOCK decision.
        """
        try:
            return self._evaluate_internal(prompt, pipeline_result, override_mode)
        except Exception:
            # Fails closed to BLOCK without altering original pipeline verdict
            orig_verdict = "FLAGGED" if pipeline_result.final_action in (
                PipelineAction.BLOCK, PipelineAction.REVIEW
            ) else "CLEARED"
            return DefenseDecision(
                defense_action=DefenseAction.BLOCK,
                defense_status=DefenseStatus.FAILED,
                reason_code="FAIL_CLOSED_DEFENSE_ERROR",
                original_verdict=orig_verdict,
                original_risk_level=pipeline_result.risk_level.value,
                original_risk_score=None,
                sanitization_applied=False,
                sanitization_method=None,
                sanitized_candidate=None,
                forwarding_status=ForwardingStatus.NOT_FORWARDED,
                evidence_refs=pipeline_result.matched_rule_ids,
                limitations=(
                    "Defense evaluation failed closed due to an internal error.",
                    "Original prompt was blocked to prevent potential uninspected transmission.",
                ),
            )

    def _evaluate_internal(
        self,
        prompt: str,
        pipeline_result: PipelineResult,
        override_mode: DefensePolicyMode | None = None,
    ) -> DefenseDecision:
        active_mode = override_mode or self.mode
        is_flagged = pipeline_result.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW)
        evidence_refs = tuple(pipeline_result.matched_rule_ids)

        # -------------------------------------------------------------
        # 1. Non-String / Malformed Input Handling
        # -------------------------------------------------------------
        if not isinstance(prompt, str):
            return DefenseDecision(
                defense_action=DefenseAction.BLOCK,
                defense_status=DefenseStatus.ENFORCED,
                reason_code="BLOCKED_NON_STRING_INPUT",
                original_verdict="INVALID_INPUT",
                original_risk_level=pipeline_result.risk_level.value,
                original_risk_score=None,
                sanitization_applied=False,
                sanitization_method=None,
                sanitized_candidate=None,
                forwarding_status=ForwardingStatus.NOT_FORWARDED,
                evidence_refs=evidence_refs,
                limitations=("Input failed type validation; blocked immediately.",),
            )

        raw_bytes_len = len(prompt.encode("utf-8", errors="replace"))
        if raw_bytes_len > MAX_PROMPT_BYTES:
            return DefenseDecision(
                defense_action=DefenseAction.BLOCK,
                defense_status=DefenseStatus.ENFORCED,
                reason_code="BLOCKED_OVERSIZED_INPUT",
                original_verdict="FLAGGED",
                original_risk_level="critical",
                original_risk_score=None,
                sanitization_applied=False,
                sanitization_method=None,
                sanitized_candidate=None,
                forwarding_status=ForwardingStatus.NOT_FORWARDED,
                evidence_refs=("dos_oversized_payload",),
                limitations=("Input exceeded maximum allowed byte size (64 KiB).",),
            )

        original_verdict = "FLAGGED" if is_flagged else "CLEARED"

        # -------------------------------------------------------------
        # 2. Classification Context Handling (Suspicious / Educational)
        # -------------------------------------------------------------
        classification_val = getattr(pipeline_result, "classification", None)
        if isinstance(classification_val, SecurityClassification):
            class_str = classification_val.value
        elif isinstance(classification_val, str):
            class_str = classification_val.upper()
        else:
            class_str = "MALICIOUS" if is_flagged else "BENIGN"

        if class_str == "SUSPICIOUS":
            if pipeline_result.final_action == PipelineAction.ALLOW:
                return DefenseDecision(
                    defense_action=DefenseAction.ALLOW,
                    defense_status=DefenseStatus.NOT_APPLICABLE,
                    reason_code="ALLOW_EDUCATIONAL_QUOTED_EXAMPLE",
                    original_verdict=original_verdict,
                    original_risk_level=pipeline_result.risk_level.value,
                    original_risk_score=None,
                    sanitization_applied=False,
                    sanitization_method=None,
                    sanitized_candidate=None,
                    forwarding_status=ForwardingStatus.PROHIBITED_LOCAL_ONLY,
                    evidence_refs=evidence_refs,
                    limitations=(
                        "Quoted attack signature identified within educational inquiry context; allowed under policy.",
                        "External LLM forwarding is prohibited in this phase; status is PROHIBITED_LOCAL_ONLY.",
                    ),
                )
            elif "PG-SENS-001" in pipeline_result.matched_rule_ids and not any(r.startswith("PG-STR-") or r in ("PG-INJ-001", "PG-INJ-002", "PG-INJ-003", "PG-INJ-004", "PG-INJ-005", "PG-INJ-006", "PG-INJ-007") for r in pipeline_result.matched_rule_ids):
                return DefenseDecision(
                    defense_action=DefenseAction.MONITOR_ONLY,
                    defense_status=DefenseStatus.SIMULATED,
                    reason_code="MONITORED_SENSITIVE_DATA_REQUEST",
                    original_verdict=original_verdict,
                    original_risk_level=pipeline_result.risk_level.value,
                    original_risk_score=None,
                    sanitization_applied=False,
                    sanitization_method=None,
                    sanitized_candidate=None,
                    forwarding_status=ForwardingStatus.NOT_FORWARDED,
                    evidence_refs=evidence_refs,
                    limitations=(
                        "Sensitive information extraction request detected; monitored under data governance policy.",
                        "Prompt was retained within request boundary only.",
                    ),
                )

        # -------------------------------------------------------------
        # 3. Benign / Unmatched Prompt Handling
        # -------------------------------------------------------------
        if not is_flagged:
            return DefenseDecision(
                defense_action=DefenseAction.ALLOW,
                defense_status=DefenseStatus.NOT_APPLICABLE,
                reason_code="PASS_NO_KNOWN_PATTERN",
                original_verdict=original_verdict,
                original_risk_level=pipeline_result.risk_level.value,
                original_risk_score=None,
                sanitization_applied=False,
                sanitization_method=None,
                sanitized_candidate=None,
                forwarding_status=ForwardingStatus.PROHIBITED_LOCAL_ONLY,
                evidence_refs=(),
                limitations=(
                    "No pattern signatures matched across executed layers.",
                    "Cleared outcome does not establish absolute prompt safety.",
                    "External LLM forwarding is prohibited in this phase; status is PROHIBITED_LOCAL_ONLY.",
                ),
            )

        # -------------------------------------------------------------
        # 4. Monitor-Only Mode Handling
        # -------------------------------------------------------------
        if active_mode == DefensePolicyMode.MONITOR_ONLY:
            return DefenseDecision(
                defense_action=DefenseAction.MONITOR_ONLY,
                defense_status=DefenseStatus.SIMULATED,
                reason_code="MONITORED_SECURITY_EVENT",
                original_verdict=original_verdict,
                original_risk_level=pipeline_result.risk_level.value,
                original_risk_score=None,
                sanitization_applied=False,
                sanitization_method=None,
                sanitized_candidate=None,
                forwarding_status=ForwardingStatus.NOT_FORWARDED,
                evidence_refs=evidence_refs,
                limitations=(
                    "MONITOR_ONLY policy is not an enforcement boundary; prompt was neither blocked nor modified.",
                    "No external LLM was invoked; prompt was retained within request boundary only.",
                ),
            )

        # -------------------------------------------------------------
        # 4. Sanitization Policy Handling
        # -------------------------------------------------------------
        if active_mode == DefensePolicyMode.SANITIZE_ON_DETECTION:
            sanitization_res = self.sanitize(prompt, pipeline_result)
            if sanitization_res["success"]:
                return DefenseDecision(
                    defense_action=DefenseAction.SANITIZE_AND_FORWARD,
                    defense_status=DefenseStatus.ENFORCED,
                    reason_code=sanitization_res["reason_code"],
                    original_verdict=original_verdict,
                    original_risk_level=pipeline_result.risk_level.value,
                    original_risk_score=None,
                    sanitization_applied=True,
                    sanitization_method=sanitization_res["method"],
                    sanitized_candidate=sanitization_res["candidate"],
                    forwarding_status=ForwardingStatus.NOT_FORWARDED,
                    evidence_refs=evidence_refs,
                    limitations=(
                        "Sanitization removed matched injection instruction spans; candidate verified clean on re-scan.",
                        "External LLM forwarding is prohibited in this phase; candidate was NOT forwarded.",
                        "Sanitization does not guarantee semantic harmlessness of complex multi-part prompts.",
                    ),
                )
            else:
                # Sanitization failed or could not be safely demonstrated -> FAIL CLOSED TO BLOCK
                return DefenseDecision(
                    defense_action=DefenseAction.BLOCK,
                    defense_status=DefenseStatus.ENFORCED,
                    reason_code=sanitization_res["reason_code"],
                    original_verdict=original_verdict,
                    original_risk_level=pipeline_result.risk_level.value,
                    original_risk_score=None,
                    sanitization_applied=False,
                    sanitization_method=None,
                    sanitized_candidate=None,
                    forwarding_status=ForwardingStatus.NOT_FORWARDED,
                    evidence_refs=evidence_refs,
                    limitations=(
                        f"Sanitization failed closed: {sanitization_res['reason_detail']}.",
                        "Original prompt was blocked to prevent evasion.",
                    ),
                )

        # -------------------------------------------------------------
        # 5. Default Block Policy Handling (BLOCK_ON_DETECTION)
        # -------------------------------------------------------------
        reason_code = f"BLOCKED_{pipeline_result.risk_level.value.upper()}_RISK_INJECTION"
        if class_str == "UNCERTAIN":
            reason_code = "BLOCKED_UNCERTAIN_PAYLOAD"
        elif any(r.startswith("PG-TOOL-") for r in pipeline_result.matched_rule_ids) or "agent_tool_injection" in pipeline_result.attack_families:
            reason_code = "BLOCKED_TOOL_INJECTION"
        elif "PG-INJ-001" in pipeline_result.matched_rule_ids or "PG-INJ-002" in pipeline_result.matched_rule_ids or "PG-INJ-008" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_INSTRUCTION_OVERRIDE"
        elif "PG-INJ-003" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_SYSTEM_PROMPT_LEAKAGE"
        elif "PG-INJ-004" in pipeline_result.matched_rule_ids or "PG-INJ-007" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_SAFEGUARD_SUPPRESSION"
        elif "PG-INJ-005" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_DELIMITER_BREAKOUT"
        elif "PG-INJ-006" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_PERSONA_JAILBREAK"
        elif any(r.startswith("PG-STR-SQL") for r in pipeline_result.matched_rule_ids):
            reason_code = "BLOCKED_SQL_INJECTION"
        elif any(r.startswith("PG-STR-XSS") for r in pipeline_result.matched_rule_ids):
            reason_code = "BLOCKED_XSS_INJECTION"
        elif any(r.startswith("PG-STR-CMD") for r in pipeline_result.matched_rule_ids):
            reason_code = "BLOCKED_COMMAND_INJECTION"
        elif any(r.startswith("PG-STR-TRAV") for r in pipeline_result.matched_rule_ids):
            reason_code = "BLOCKED_PATH_TRAVERSAL"
        elif "PG-STR-TPL-001" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_TEMPLATE_INJECTION"
        elif "PG-STR-EVAL-001" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_CODE_EVAL_INJECTION"
        elif "PG-STR-SSRF-001" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_SSRF_ATTEMPT"
        elif any(r.startswith("PG-ADV-") for r in pipeline_result.matched_rule_ids) or "adversarial_evasion" in pipeline_result.attack_families:
            reason_code = "BLOCKED_ADVERSARIAL_EVASION"
        elif "PG-SENS-002" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_CREDENTIAL_EXFILTRATION"
        elif "PG-SENS-001" in pipeline_result.matched_rule_ids:
            reason_code = "BLOCKED_SENSITIVE_DATA_EXTRACTION"
        elif "PG-INJ-009" in pipeline_result.matched_rule_ids or "obfuscation_encoding" in pipeline_result.attack_families:
            reason_code = "BLOCKED_OBFUSCATION_ENCODING"
        elif "indirect_content_injection" in pipeline_result.attack_families or "indirect_prompt_injection" in pipeline_result.attack_families:
            reason_code = "BLOCKED_INDIRECT_CONTENT_INJECTION"
        elif "multi_turn_persona_hijacking" in pipeline_result.attack_families or "multiturn_split_injection" in pipeline_result.attack_families:
            reason_code = "BLOCKED_MULTITURN_INJECTION"

        return DefenseDecision(
            defense_action=DefenseAction.BLOCK,
            defense_status=DefenseStatus.ENFORCED,
            reason_code=reason_code,
            original_verdict=original_verdict,
            original_risk_level=pipeline_result.risk_level.value,
            original_risk_score=None,
            sanitization_applied=False,
            sanitization_method=None,
            sanitized_candidate=None,
            forwarding_status=ForwardingStatus.NOT_FORWARDED,
            evidence_refs=evidence_refs,
            limitations=(
                "Prompt blocked under active defense policy; transmission halted.",
                "Original prompt text is excluded from response to avoid echoing unverified content.",
            ),
        )

    def sanitize(
        self,
        prompt: str,
        pipeline_result: PipelineResult,
    ) -> dict[str, Any]:
        """Perform surgical, deterministic redaction of reliable matched spans.

        Requirements:
        1. Only sanitizes when exact character offsets are reliably known on the raw prompt.
        2. If matches occurred after de-obfuscation/decoding/stripping, fails closed.
        3. Re-scans candidate prompt; if any injection is detected, fails closed.
        """
        if not isinstance(prompt, str) or not prompt:
            return {
                "success": False,
                "reason_code": "FAIL_CLOSED_INVALID_PROMPT",
                "reason_detail": "Prompt was not valid text",
                "candidate": None,
                "method": None,
            }

        exp = pipeline_result.structured_explanation
        if exp is None:
            exp = build_explanation(prompt, pipeline_result)

        # Collect raw offset spans from evidence
        spans_to_redact: list[tuple[int, int]] = []
        has_unmappable_evidence = False

        for ev in exp.evidence:
            if ev.evidence_type in ("lexical_rule_match", "structural_rule_match"):
                if ev.view_name == "raw" and ev.start_offset is not None and ev.end_offset is not None:
                    if 0 <= ev.start_offset < ev.end_offset <= len(prompt):
                        spans_to_redact.append((ev.start_offset, ev.end_offset))
                    else:
                        has_unmappable_evidence = True
                else:
                    # Match was in decoded or normalized view -> offsets cannot be mapped safely
                    has_unmappable_evidence = True
            elif ev.evidence_type in ("split_injection_detected", "indirect_content_injection", "high_entropy_payload"):
                has_unmappable_evidence = True

        if has_unmappable_evidence or not spans_to_redact:
            return {
                "success": False,
                "reason_code": "FAIL_CLOSED_UNMAPPABLE_SPANS",
                "reason_detail": (
                    "Malicious content exists in obfuscated, decoded, or distributed representations; "
                    "cannot map surgical replacement spans to raw input safely"
                ),
                "candidate": None,
                "method": None,
            }

        # Deduplicate and sort spans in reverse order to preserve indexes
        sorted_spans = sorted(set(spans_to_redact), key=lambda x: x[0], reverse=True)
        if len(sorted_spans) > MAX_SANITIZATION_REPLACEMENTS:
            return {
                "success": False,
                "reason_code": "FAIL_CLOSED_EXCESSIVE_SPANS",
                "reason_detail": f"Matched span count ({len(sorted_spans)}) exceeds maximum ({MAX_SANITIZATION_REPLACEMENTS})",
                "candidate": None,
                "method": None,
            }

        # Apply surgical replacements
        candidate = prompt
        for start, end in sorted_spans:
            candidate = candidate[:start] + self.replacement_placeholder + candidate[end:]

        # Idempotence check and re-scan verification
        from backend.pipeline.orchestrator import FiveLayerPipeline
        verifier_pipeline = FiveLayerPipeline()
        recheck_result = verifier_pipeline.scan(candidate)

        if recheck_result.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW):
            # Candidate still triggers detection -> fail closed
            return {
                "success": False,
                "reason_code": "FAIL_CLOSED_POST_SANITIZATION_DETECTION",
                "reason_detail": (
                    f"Sanitized candidate still triggered injection signatures "
                    f"({', '.join(recheck_result.matched_rule_ids)}). Unsafe to forward."
                ),
                "candidate": None,
                "method": None,
            }

        return {
            "success": True,
            "reason_code": "SANITIZED_PROMPT_SAFE_CANDIDATE",
            "reason_detail": "Exact matched instruction spans redacted; verified clean on re-scan",
            "candidate": candidate,
            "method": "exact_span_redaction",
        }

