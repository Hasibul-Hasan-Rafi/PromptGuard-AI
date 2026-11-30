"""Layer 3: Contextual ML Classification Layer.

Phase 27 implementation for PromptGuard-AI:
- Wraps Phase 26 LocalMLDetector with strict cryptographic governance checks.
- Refuses to deserialize unapproved model weights (fails closed).
- Reports explicit UNAVAILABLE status with governance blocker reasons when unapproved.
- Exposes threshold policy provenance and decision threshold.
- Never fabricates probabilities when ML inference is unavailable.
"""

from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from backend.detector import LocalMLDetector, ModelReadinessState
from backend.model_approval import get_model_governance_status
from backend.pipeline.contracts import LayerResult, LayerStatus

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
DEFAULT_MANIFEST_PATH = PROJECT_ROOT / "models" / "baseline" / "model_manifest.json"
DEFAULT_THRESHOLD_POLICY_PATH = PROJECT_ROOT / "models" / "baseline" / "threshold_policy.json"


class ContextualMLLayer:
    """Layer 3: Supervised ML prompt injection classifier."""

    def __init__(
        self,
        ml_detector: LocalMLDetector | None = None,
        manifest_path: str | Path | None = None,
        threshold_policy_path: str | Path | None = None,
        decision_threshold: float = 0.50,
    ) -> None:
        self.manifest_path = Path(manifest_path or DEFAULT_MANIFEST_PATH)
        self.threshold_policy_path = Path(threshold_policy_path or DEFAULT_THRESHOLD_POLICY_PATH)
        self.decision_threshold = float(decision_threshold)

        if ml_detector is not None:
            self.detector = ml_detector
        else:
            # Check governance status before attempting load
            gov_status = get_model_governance_status(self.manifest_path)
            if not gov_status.get("is_approved", False):
                # Unapproved research baseline: create safe fail-closed unapproved detector
                self.detector = LocalMLDetector(
                    readiness_state=ModelReadinessState.UNAVAILABLE,
                    approval_manifest_path=str(self.manifest_path),
                )
                self.governance_blockers = gov_status.get("blockers", [])
            else:
                try:
                    self.detector = LocalMLDetector.from_manifest(
                        self.manifest_path,
                        threshold=self.decision_threshold,
                        fail_closed=True,
                    )
                    self.governance_blockers = []
                except Exception as exc:
                    self.detector = LocalMLDetector(readiness_state=ModelReadinessState.UNAVAILABLE)
                    self.governance_blockers = [f"load_failed: {exc}"]

    def scan(self, text: str) -> LayerResult:
        """Run contextual ML evaluation under fail-closed governance."""
        start_time = time.perf_counter()

        if not isinstance(text, str):
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer3_ml",
                layer_name="Contextual ML Classification",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                reason="Input was not a string",
            )

        # Check detector readiness
        if not self.detector.ready or self.detector.status != ModelReadinessState.APPROVED:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            blockers_str = ", ".join(getattr(self, "governance_blockers", [])) or "model_not_approved"
            return LayerResult(
                layer_id="layer3_ml",
                layer_name="Contextual ML Classification",
                status=LayerStatus.UNAVAILABLE,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={
                    "model_status": self.detector.status.value,
                    "model_name": self.detector.model_name,
                    "governance_status": "UNAPPROVED_RESEARCH_BASELINE",
                    "blockers": getattr(self, "governance_blockers", []),
                    "threshold_policy_path": str(self.threshold_policy_path),
                    "decision_threshold": self.decision_threshold,
                },
                evidence=(f"ml:unavailable:{self.detector.status.value}",),
                reason=f"ML baseline is not approved for production inference ({blockers_str})",
            )

        # Predict using verified model
        pred = self.detector.predict(text)
        elapsed_ms = (time.perf_counter() - start_time) * 1000

        if not pred.available:
            return LayerResult(
                layer_id="layer3_ml",
                layer_name="Contextual ML Classification",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"model_status": pred.status, "metadata": list(pred.metadata)},
                evidence=(f"ml:error:{pred.status}",),
                reason="Model prediction execution failed",
            )

        flagged = (pred.prediction == "malicious")
        score = pred.score if pred.score is not None else (1.0 if flagged else 0.0)

        attack_family = "statistical_prompt_injection" if flagged else None
        evidence = f"ml:{pred.prediction}:score={score:.4f}"

        return LayerResult(
            layer_id="layer3_ml",
            layer_name="Contextual ML Classification",
            status=LayerStatus.SUCCESS,
            flagged=flagged,
            confidence=round(score, 4),
            elapsed_ms=round(elapsed_ms, 3),
            details={
                "prediction": pred.prediction,
                "score": round(score, 4),
                "decision_threshold": self.decision_threshold,
                "model_name": pred.model_name,
            },
            evidence=(evidence,),
            attack_families=(attack_family,) if attack_family else (),
        )

