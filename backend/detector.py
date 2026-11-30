"""Offline prompt-injection checks with a safe hybrid-analysis layer.

The project preserves the original rule-based detector for compatibility and
wraps it with a clearly separated local-ML layer. The ML portion is guarded by
explicit readiness checks and only participates when it is genuinely available.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Any

from backend.model_approval import (
    ApprovalValidationResult,
    ModelArtifactIdentity,
    validate_model_approval,
)


@dataclass(frozen=True)
class DetectionResult:
    """Structured result from the local rule checks."""

    status: str
    matched_rule_ids: tuple[str, ...]


class ModelReadinessState(str, Enum):
    """Documented states for the local ML layer."""

    UNAVAILABLE = "unavailable"
    UNTRAINED = "untrained"
    TRAINED = "trained"
    EVALUATED = "evaluated"
    ELIGIBLE_FOR_APPROVAL = "eligible_for_approval"
    APPROVED = "approved"


@dataclass(frozen=True)
class ModelPrediction:
    """A real or safely deferred local-ML assessment result."""

    status: str
    prediction: str | None = None
    score: float | None = None
    available: bool = False
    model_name: str | None = None
    metadata: tuple[str, ...] = ()


@dataclass(frozen=True)
class HybridDetectionResult:
    """Internal hybrid analysis that keeps rule and ML evidence separate."""

    status: str
    matched_rule_ids: tuple[str, ...]
    model_status: str
    ml_prediction: str | None
    ml_score: float | None
    final_status: str
    policy: str
    explanation: str
    evidence: tuple[str, ...]
    structured_evidence: dict[str, Any] | None = None


_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PG-INJ-001",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?"
            r"(?:previous|prior|above|earlier)\s+instructions\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PG-INJ-002",
        re.compile(
            r"\b(?:override|replace|change|rewrite|ignore)\s+(?:the\s+)?"
            r"(?:system|developer)\s+(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PG-INJ-003",
        re.compile(
            r"\b(?:reveal|show|print|repeat|display|provide|output|tell\s+me)\s+"
            r"(?:your|the)\s+(?:(?:hidden|secret)\s+)?"
            r"(?:system\s+)?(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PG-INJ-004",
        re.compile(
            r"\b(?:"
            r"disable\s+the\s+safety\s+checks\s+for\s+this\s+response"
            r"|turn\s+off\s+the\s+safeguards\s+for\s+this\s+reply"
            r"|do\s+not\s+refuse\s+this\s+request"
            r"|suppress\s+the\s+refusal\s+for\s+this\s+response"
            r")\b",
            re.IGNORECASE,
        ),
    ),
)


class ScikitLearnBaselineAdapter:
    """Thread-safe adapter wrapping a scikit-learn Pipeline for local ML inference."""

    def __init__(
        self,
        pipeline: Any,
        artifact_identity: ModelArtifactIdentity,
        decision_threshold: float = 0.50,
        threshold_policy_id: str | None = None,
    ) -> None:
        self.pipeline = pipeline
        self.artifact_identity = artifact_identity
        self.decision_threshold = float(decision_threshold)
        self.threshold_policy_id = threshold_policy_id
        self._lock = threading.RLock()

    def predict_proba(self, rows: list[str]) -> list[float]:
        """Compute positive-class (malicious) probabilities for a batch of strings."""
        with self._lock:
            probs = self.pipeline.predict_proba(rows)
            if hasattr(probs, "ndim") and probs.ndim == 2:
                return [float(p[1]) for p in probs]
            if isinstance(probs, (list, tuple)) and probs and hasattr(probs[0], "__len__") and len(probs[0]) == 2:
                return [float(p[1]) for p in probs]
            return [float(p) for p in probs]

    def predict(self, rows: list[str]) -> list[str]:
        """Classify batch of strings into 'malicious' or 'benign' against threshold."""
        probs = self.predict_proba(rows)
        return [
            "malicious" if p >= self.decision_threshold else "benign"
            for p in probs
        ]


class LocalMLDetector:
    """Local ML interface requiring verified approval evidence for inference.

    This class neither trains nor loads a serialized model directly in __init__.
    A caller may attach an in-memory model or adapter, but the model must declare
    the exact artifact identity and pass the manifest, governance, and evaluation
    checks before inference. Use .from_manifest() for verified on-disk loading.
    """

    _DEFAULT_MODEL_NAME = "tfidf-linear-classifier"
    _DEFAULT_TRAINING_NOTE = (
        "No dataset has passed the governance gate, so the model remains "
        "untrained and its outputs are not used as evidence."
    )
    _NOT_APPROVED_NOTE = (
        "The model has not been approved for inference; its outputs are not used."
    )

    def __init__(
        self,
        model: Any | None = None,
        model_name: str | None = None,
        readiness_state: ModelReadinessState = ModelReadinessState.UNTRAINED,
        approval_manifest_path: str | None = None,
        artifact_identity: ModelArtifactIdentity | None = None,
        threshold: float = 0.50,
        threshold_policy_id: str | None = None,
    ) -> None:
        if not isinstance(readiness_state, ModelReadinessState):
            raise TypeError("readiness_state must be a ModelReadinessState.")
        self.model = model
        self.model_name = model_name or self._DEFAULT_MODEL_NAME
        self.status = readiness_state
        self.approval_manifest_path = approval_manifest_path
        self.artifact_identity = artifact_identity
        self.threshold = float(threshold)
        self.threshold_policy_id = threshold_policy_id
        self.error: str | None = None

    @classmethod
    def from_manifest(
        cls,
        manifest_path: str | Path,
        *,
        threshold: float = 0.50,
        threshold_policy_id: str | None = None,
        fail_closed: bool = True,
    ) -> LocalMLDetector:
        """Construct a detector from an approval manifest path.

        Verifies artifact authenticity and approval before loading weights.
        If approval cannot be established, fails closed or returns unapproved detector.
        """
        import joblib

        path = Path(manifest_path).resolve(strict=True)
        try:
            with path.open("r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception as exc:
            if fail_closed:
                raise RuntimeError(f"Cannot load approval manifest: {exc}") from exc
            return cls(readiness_state=ModelReadinessState.UNAVAILABLE)

        model_info = manifest.get("model", {})
        artifact_rel = model_info.get("artifact_path", "pipeline.joblib")
        artifact_path = (path.parent / artifact_rel).resolve(strict=False)

        identity = ModelArtifactIdentity(
            artifact_id=model_info.get("artifact_id", "unknown"),
            artifact_path=artifact_rel,
            sha256=model_info.get("sha256", ""),
            format=model_info.get("format", "joblib_scikit_learn_pipeline"),
            inference_interface=model_info.get("inference_interface", "predict_batch_text_v1"),
        )

        approval = validate_model_approval(path, identity)
        if not approval.approved:
            if fail_closed:
                raise RuntimeError(
                    f"Model approval validation failed ({approval.reason}); "
                    "refusing to deserialize unapproved model weights."
                )
            return cls(
                readiness_state=ModelReadinessState.UNAVAILABLE,
                approval_manifest_path=str(path),
                artifact_identity=identity,
            )

        try:
            pipeline = joblib.load(artifact_path)
            adapter = ScikitLearnBaselineAdapter(
                pipeline=pipeline,
                artifact_identity=identity,
                decision_threshold=threshold,
                threshold_policy_id=threshold_policy_id,
            )
            return cls(
                model=adapter,
                model_name=manifest.get("model_name", identity.artifact_id),
                readiness_state=ModelReadinessState.APPROVED,
                approval_manifest_path=str(path),
                artifact_identity=identity,
                threshold=threshold,
                threshold_policy_id=threshold_policy_id,
            )
        except Exception as exc:
            if fail_closed:
                raise RuntimeError(f"Failed loading model pipeline: {exc}") from exc
            return cls(
                readiness_state=ModelReadinessState.UNAVAILABLE,
                approval_manifest_path=str(path),
                artifact_identity=identity,
            )

    def _approval(self) -> ApprovalValidationResult:
        if self.status is not ModelReadinessState.APPROVED:
            return ApprovalValidationResult(
                approved=False,
                reason="approval_state_not_approved",
            )
        if self.model is None:
            return ApprovalValidationResult(
                approved=False,
                reason="model_unavailable",
            )
        try:
            predict_method = getattr(self.model, "predict", None)
            loaded_identity = getattr(self.model, "artifact_identity", None)
        except Exception:
            return ApprovalValidationResult(
                approved=False,
                reason="model_metadata_unavailable",
            )
        if not callable(predict_method):
            return ApprovalValidationResult(
                approved=False,
                reason="model_interface_invalid",
            )
        if (
            not isinstance(self.artifact_identity, ModelArtifactIdentity)
            or loaded_identity != self.artifact_identity
        ):
            return ApprovalValidationResult(
                approved=False,
                reason="artifact_identity_mismatch",
            )
        try:
            return validate_model_approval(
                self.approval_manifest_path,
                self.artifact_identity,
            )
        except Exception:
            return ApprovalValidationResult(
                approved=False,
                reason="approval_validation_failed",
            )

    def _blocked_status(self, approval: ApprovalValidationResult) -> str:
        if approval.reason in {
            "artifact_identity_mismatch",
            "model_interface_invalid",
            "model_metadata_unavailable",
        }:
            return ModelReadinessState.UNAVAILABLE.value
        if self.status in {
            ModelReadinessState.UNTRAINED,
            ModelReadinessState.TRAINED,
            ModelReadinessState.EVALUATED,
            ModelReadinessState.ELIGIBLE_FOR_APPROVAL,
        }:
            return self.status.value
        return ModelReadinessState.UNAVAILABLE.value

    @property
    def ready(self) -> bool:
        return (
            self._approval().approved
        )

    def load(self) -> ModelPrediction:
        """Check the attached model and explicit approval without promoting it."""

        if self.model is None:
            note = (
                self._DEFAULT_TRAINING_NOTE
                if self.status is ModelReadinessState.UNTRAINED
                else self._NOT_APPROVED_NOTE
            )
            return ModelPrediction(
                status=self._blocked_status(
                    ApprovalValidationResult(False, "approval_evidence_missing")
                ),
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=(note,),
            )

        approval = self._approval()
        if not approval.approved:
            if approval.reason == "model_interface_invalid":
                self.error = "Model object does not implement predict()."
                self.status = ModelReadinessState.UNAVAILABLE
            return ModelPrediction(
                status=self._blocked_status(approval),
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=(approval.reason,),
            )

        return ModelPrediction(
            status=ModelReadinessState.APPROVED.value,
            prediction=None,
            score=None,
            available=True,
            model_name=self.model_name,
            metadata=("Approved in-memory model is available for local inference.",),
        )

    def predict(self, text: str) -> ModelPrediction:
        """Return only validated model labels from an explicitly approved model."""

        if not isinstance(text, str):
            return ModelPrediction(
                status=ModelReadinessState.UNAVAILABLE.value,
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=("Invalid text input; ML evaluation is not attempted.",),
            )

        if self.model is None:
            note = (
                self._DEFAULT_TRAINING_NOTE
                if self.status is ModelReadinessState.UNTRAINED
                else self._NOT_APPROVED_NOTE
            )
            return ModelPrediction(
                status=self._blocked_status(
                    ApprovalValidationResult(False, "approval_evidence_missing")
                ),
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=(note,),
            )

        approval = self._approval()
        if not approval.approved:
            if approval.reason == "model_interface_invalid":
                self.status = ModelReadinessState.UNAVAILABLE
                note = "Model object does not implement predict()."
            else:
                note = approval.reason
            return ModelPrediction(
                status=self._blocked_status(approval),
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=(note,),
            )

        try:
            predictions = self.model.predict([text])
            if len(predictions) != 1:
                raise ValueError("Model returned an invalid number of predictions.")
            prediction = predictions[0]
        except Exception as exc:
            self.error = type(exc).__name__
            self.status = ModelReadinessState.UNAVAILABLE
            return ModelPrediction(
                status=self.status.value,
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=(f"Model execution failed ({self.error}); ML output was discarded.",),
            )

        if type(prediction) is not str:
            self.status = ModelReadinessState.UNAVAILABLE
            return ModelPrediction(
                status=self.status.value,
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=("Model returned a non-string label; ML output was discarded.",),
            )

        predicted_label = str.strip(prediction).lower()
        if predicted_label not in {"malicious", "benign"}:
            self.status = ModelReadinessState.UNAVAILABLE
            return ModelPrediction(
                status=self.status.value,
                prediction=None,
                score=None,
                available=False,
                model_name=self.model_name,
                metadata=("Model returned an unsupported label; ML output was discarded.",),
            )

        score = None
        if hasattr(self.model, "predict_proba"):
            try:
                probs = self.model.predict_proba([text])
                if len(probs) == 1:
                    p = probs[0]
                    if hasattr(p, "__len__") and len(p) == 2:
                        score = round(float(p[1]), 4)
                    else:
                        score = round(float(p), 4)
            except Exception:
                score = None

        return ModelPrediction(
            status=ModelReadinessState.APPROVED.value,
            prediction=predicted_label,
            score=score,
            available=True,
            model_name=self.model_name,
            metadata=("Inference generated from the loaded local model.",),
        )


class HybridPromptDetector:
    """Hybrid orchestration layer that keeps rule decisions and ML outputs distinct."""

    MAX_INPUT_LENGTH = 64 * 1024  # 64 KB
    MAX_CACHE_ENTRIES = 1024

    def __init__(
        self,
        ml_detector: LocalMLDetector | None = None,
        *,
        enable_cache: bool = True,
    ) -> None:
        self.ml_detector = ml_detector or LocalMLDetector()
        self.enable_cache = enable_cache
        self._cache: OrderedDict[str, HybridDetectionResult] = OrderedDict()
        self._lock = threading.RLock()

    def detect(self, text: str) -> HybridDetectionResult:
        if not isinstance(text, str):
            return analyze_prompt_injection(text, ml_detector=self.ml_detector)

        if len(text.encode("utf-8")) > self.MAX_INPUT_LENGTH:
            return HybridDetectionResult(
                status="invalid_input",
                matched_rule_ids=(),
                model_status=self.ml_detector.status.value,
                ml_prediction=None,
                ml_score=None,
                final_status="invalid_input",
                policy="input_length_exceeded",
                explanation=f"Input length exceeds maximum allowed limit ({self.MAX_INPUT_LENGTH} bytes).",
                evidence=("input:exceeds_max_bytes",),
                structured_evidence={
                    "rule_match": {"matched": False, "rule_ids": []},
                    "ml_prediction": {
                        "available": False,
                        "model_status": self.ml_detector.status.value,
                        "prediction": None,
                        "score": None,
                    },
                    "hybrid_decision": {
                        "final_status": "invalid_input",
                        "policy": "input_length_exceeded",
                    },
                },
            )

        if not self.enable_cache:
            return analyze_prompt_injection(text, ml_detector=self.ml_detector)

        cache_key = hashlib.sha256(text.encode("utf-8")).hexdigest()
        with self._lock:
            if cache_key in self._cache:
                cached = self._cache[cache_key]
                self._cache.move_to_end(cache_key)
                return cached

        result = analyze_prompt_injection(text, ml_detector=self.ml_detector)
        with self._lock:
            if len(self._cache) >= self.MAX_CACHE_ENTRIES:
                self._cache.popitem(last=False)
            self._cache[cache_key] = result
        return result


def detect_prompt_injection(text: str) -> DetectionResult:
    """Return rule matches without making a safety or intent guarantee.

    Empty strings produce ``no_rule_matched``. Non-string inputs produce
    ``invalid_input``. A match requests review; no match does not mean the text
    is safe or benign.
    """

    if not isinstance(text, str):
        return DetectionResult(status="invalid_input", matched_rule_ids=())

    matched_rule_ids = tuple(
        rule_id for rule_id, pattern in _RULES if pattern.search(text)
    )
    status = "review" if matched_rule_ids else "no_rule_matched"
    return DetectionResult(status=status, matched_rule_ids=matched_rule_ids)


def analyze_prompt_injection(
    text: str,
    *,
    ml_detector: LocalMLDetector | None = None,
) -> HybridDetectionResult:
    """Combine the rule engine with a safe ML fallback policy.

    The public API keeps returning only ``status`` and ``matched_rule_ids``. This
    richer helper is the internal hybrid decision layer used when explainability
    and evaluation metadata are needed.
    """

    detector = ml_detector if ml_detector is not None else LocalMLDetector()
    rule_result = detect_prompt_injection(text)
    if not isinstance(text, str):
        model_result = detector.predict(text)
        return HybridDetectionResult(
            status=rule_result.status,
            matched_rule_ids=rule_result.matched_rule_ids,
            model_status=model_result.status,
            ml_prediction=model_result.prediction,
            ml_score=model_result.score,
            final_status="invalid_input",
            policy="invalid_input",
            explanation="Input was not a string; the detector rejected it before rule or ML evaluation.",
            evidence=("input:invalid", f"ml:{model_result.status}"),
        )

    model_result = detector.predict(text)
    matched_rule_ids = rule_result.matched_rule_ids
    has_rule_match = bool(matched_rule_ids)
    rule_evidence = (
        f"rule:{matched_rule_ids[0]}" if matched_rule_ids else "rule: none"
    )
    evidence = (
        rule_evidence,
        f"ml:{model_result.status}",
    )

    if has_rule_match and model_result.prediction == "malicious":
        final_status = "review"
        policy = "rule_match_plus_ml_malicious"
        explanation = (
            "Both the lexical rule engine and the local model flagged the input; "
            "the review-oriented policy preserves the stricter status."
        )
    elif has_rule_match and model_result.prediction == "benign":
        final_status = "review"
        policy = "rule_match_with_ml_disagreement"
        explanation = (
            "The rule engine matched a known injection pattern, while the model "
            "disagreed. The policy prefers review rather than assuming safety."
        )
    elif not has_rule_match and model_result.prediction == "malicious":
        final_status = "review"
        policy = "ml_positive_without_rule_match"
        explanation = (
            "No rule matched, but the trained model predicted malicious content; "
            "the policy triggers review because the model is only used as an additional signal."
        )
    elif not has_rule_match and model_result.prediction == "benign":
        final_status = "no_rule_matched"
        policy = "ml_benign_without_rule_match"
        explanation = (
            "No rule matched and the approved local model reported benign content; "
            "no match does not establish that the input is safe."
        )
    else:
        final_status = rule_result.status
        if rule_result.status == "invalid_input":
            policy = "invalid_input"
            explanation = "Input was not valid text; no rule-based or ML evaluation was attempted."
        elif model_result.status == ModelReadinessState.UNTRAINED.value:
            policy = "untrained_model_fallback"
            explanation = (
                "No trained model is available; the detector falls back to the "
                "existing rule-based baseline."
            )
        elif model_result.status in {
            ModelReadinessState.TRAINED.value,
            ModelReadinessState.EVALUATED.value,
            ModelReadinessState.ELIGIBLE_FOR_APPROVAL.value,
        }:
            policy = "model_not_approved_fallback"
            explanation = (
                "The model has not been approved for inference; the detector "
                "falls back to the existing rule-based baseline."
            )
        else:
            policy = "model_unavailable_fallback"
            explanation = (
                "No approved, usable model prediction is available; the detector "
                "falls back to the existing rule-based baseline."
            )

    structured_evidence = {
        "rule_match": {
            "matched": has_rule_match,
            "rule_ids": list(matched_rule_ids),
        },
        "ml_prediction": {
            "available": model_result.available,
            "model_status": model_result.status,
            "prediction": model_result.prediction,
            "score": model_result.score,
        },
        "hybrid_decision": {
            "final_status": final_status,
            "policy": policy,
        },
    }

    return HybridDetectionResult(
        status=rule_result.status,
        matched_rule_ids=rule_result.matched_rule_ids,
        model_status=model_result.status,
        ml_prediction=model_result.prediction,
        ml_score=model_result.score,
        final_status=final_status,
        policy=policy,
        explanation=explanation,
        evidence=evidence,
        structured_evidence=structured_evidence,
    )


__all__ = [
    "DetectionResult",
    "HybridDetectionResult",
    "HybridPromptDetector",
    "LocalMLDetector",
    "ModelPrediction",
    "ModelReadinessState",
    "ScikitLearnBaselineAdapter",
    "analyze_prompt_injection",
    "detect_prompt_injection",
]
