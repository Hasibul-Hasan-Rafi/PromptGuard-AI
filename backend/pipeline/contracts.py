"""Shared contracts, data models, and enums for the Five-Layer Detection Pipeline.

Phase 27 implementation for PromptGuard-AI:
- Defines standardized status codes, risk levels, and actions.
- Enforces structured evidence across all 5 layers.
- Supports lossless mapping to legacy and V2 API contracts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import time
from typing import Any

from backend.detector import DetectionResult


class LayerStatus(str, Enum):
    """Operational status of an individual detection layer."""

    SUCCESS = "success"
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"
    ERROR = "error"
    DEGRADED = "degraded"


class RiskLevel(str, Enum):
    """Calibrated composite risk categorization."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    BENIGN = "benign"


class PipelineAction(str, Enum):
    """Final operational decision recommended by the composite risk arbiter."""

    BLOCK = "block"
    REVIEW = "review"
    ALLOW = "allow"


class SecurityClassification(str, Enum):
    """Consistent four-tier security classification."""

    BENIGN = "BENIGN"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNCERTAIN = "UNCERTAIN"


@dataclass(frozen=True)
class LayerResult:
    """Standardized output emitted by each detection layer."""

    layer_id: str
    layer_name: str
    status: LayerStatus
    flagged: bool
    confidence: float | None
    elapsed_ms: float
    details: dict[str, Any] = field(default_factory=dict)
    evidence: tuple[str, ...] = ()
    attack_families: tuple[str, ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class PipelineResult:
    """Comprehensive composite result of the five-layer detection scan."""

    text_hash: str
    final_action: PipelineAction
    risk_level: RiskLevel
    matched_rule_ids: tuple[str, ...]
    attack_families: tuple[str, ...]
    layer_results: dict[str, LayerResult]
    explanation: str
    policy_applied: str
    elapsed_ms_total: float
    structured_explanation: Any | None = None
    defense_decision: Any | None = None
    classification: SecurityClassification = SecurityClassification.BENIGN
    confidence_assessment: Any | None = None
    context_analysis: Any | None = None

    @property
    def status(self) -> str:
        """Compatibility property matching legacy detector status."""
        if self.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW):
            return "review"
        return "no_rule_matched"

    def to_legacy_result(self) -> DetectionResult:
        """Map to existing legacy DetectionResult object."""
        try:
            from backend.result_contract import _V2_RULE_ORDER
            ordered_rules = tuple(
                sorted(
                    self.matched_rule_ids,
                    key=lambda r: _V2_RULE_ORDER.get(r, 9999),
                )
            )
        except Exception:
            ordered_rules = self.matched_rule_ids
        return DetectionResult(
            status=self.status,
            matched_rule_ids=ordered_rules,
        )

    def to_v2_payload(self) -> dict[str, Any]:
        """Map to existing V2 API response envelope with backward-compatible extension."""
        outcome = "DETECTED" if self.final_action in (PipelineAction.BLOCK, PipelineAction.REVIEW) else "NO_KNOWN_PATTERN"
        classification_val = self.classification.value if hasattr(self.classification, "value") else str(self.classification)
        payload = {
            "schema_version": "2",
            "outcome": outcome,
            "classification": classification_val,
            "evidence": {
                "classification": classification_val,
                "matched_rule_ids": list(self.matched_rule_ids),
                "risk_level": self.risk_level.value,
                "final_action": self.final_action.value,
                "attack_families": list(self.attack_families),
                "policy_applied": self.policy_applied,
                "elapsed_ms_total": round(self.elapsed_ms_total, 2),
                "layers": {
                    lid: {
                        "name": lr.layer_name,
                        "status": lr.status.value,
                        "flagged": lr.flagged,
                        "elapsed_ms": round(lr.elapsed_ms, 2),
                        "evidence": list(lr.evidence),
                        "attack_families": list(lr.attack_families),
                        "reason": lr.reason,
                    }
                    for lid, lr in self.layer_results.items()
                },
            },
        }
        if self.structured_explanation is not None:
            if hasattr(self.structured_explanation, "to_dict"):
                payload["evidence"]["explanation"] = self.structured_explanation.to_dict()
            elif isinstance(self.structured_explanation, dict):
                payload["evidence"]["explanation"] = self.structured_explanation
        if self.defense_decision is not None:
            if hasattr(self.defense_decision, "to_dict"):
                payload["evidence"]["defense"] = self.defense_decision.to_dict()
            elif isinstance(self.defense_decision, dict):
                payload["evidence"]["defense"] = self.defense_decision
        if self.confidence_assessment is not None:
            if hasattr(self.confidence_assessment, "to_dict"):
                payload["evidence"]["confidence_assessment"] = self.confidence_assessment.to_dict()
            elif isinstance(self.confidence_assessment, dict):
                payload["evidence"]["confidence_assessment"] = self.confidence_assessment
        if self.context_analysis is not None:
            if hasattr(self.context_analysis, "to_dict"):
                payload["evidence"]["context_analysis"] = self.context_analysis.to_dict()
            elif isinstance(self.context_analysis, dict):
                payload["evidence"]["context_analysis"] = self.context_analysis
        return payload
