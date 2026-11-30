"""Five-Layer Prompt Injection Detection Pipeline Orchestrator.

Phase 27 implementation for PromptGuard-AI:
- Coordinates Layer 1 (Heuristic & De-obfuscation), Layer 2 (Semantic Vector Similarity),
  Layer 3 (Contextual ML), Layer 4 (Multi-Turn State Tracking), and Layer 5 (Indirect Content).
- Measures empirical per-layer elapsed time with monotonic clocks.
- Aggregates evidence under a documented risk policy without blind score averaging.
- Clearly reports degraded/unavailable states and preserves rule-based fallback.
- Emits backward-compatible legacy and V2 API payloads.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import time
from typing import Any

from backend.detector import DetectionResult
from backend.pipeline.contracts import (
    LayerResult,
    LayerStatus,
    PipelineAction,
    PipelineResult,
    RiskLevel,
    SecurityClassification,
)
from backend.pipeline.defense import ActiveDefenseEngine, DefensePolicyMode
from backend.pipeline.detection_fusion import DetectionFusionEngine
from backend.pipeline.explanation import build_explanation
from backend.pipeline.layer1_heuristic import HeuristicDeobfuscationLayer
from backend.pipeline.layer2_semantic import SemanticSimilarityLayer
from backend.pipeline.layer3_ml import ContextualMLLayer
from backend.pipeline.layer4_multiturn import MultiTurnTracker
from backend.pipeline.layer5_indirect import IndirectContentInspector
from backend.pipeline.multimodal import (
    ALL_MULTIMODAL_EXTENSIONS,
    MultimodalInspector,
)


class FiveLayerPipeline:
    """Orchestrator for the Five-Layer Prompt Injection Detection Architecture."""

    def __init__(
        self,
        layer1: HeuristicDeobfuscationLayer | None = None,
        layer2: SemanticSimilarityLayer | None = None,
        layer3: ContextualMLLayer | None = None,
        layer4: MultiTurnTracker | None = None,
        layer5: IndirectContentInspector | None = None,
        multimodal_inspector: MultimodalInspector | None = None,
        defense_engine: ActiveDefenseEngine | None = None,
        fusion_engine: DetectionFusionEngine | None = None,
    ) -> None:
        self.layer1 = layer1 or HeuristicDeobfuscationLayer()
        self.layer2 = layer2 or SemanticSimilarityLayer()
        self.layer3 = layer3 or ContextualMLLayer()
        self.layer4 = layer4 or MultiTurnTracker()
        self.layer5 = layer5 or IndirectContentInspector()
        self.multimodal_inspector = multimodal_inspector or MultimodalInspector()
        self.defense_engine = defense_engine or ActiveDefenseEngine()
        self.fusion_engine = fusion_engine or DetectionFusionEngine()

    def scan(
        self,
        text: str,
        session_id: str | None = None,
        indirect_file: str | Path | None = None,
        indirect_url: str | None = None,
        multimodal_file: str | Path | None = None,
        multimodal_bytes: bytes | None = None,
        defense_mode: DefensePolicyMode | str | None = None,
    ) -> PipelineResult:
        """Execute the five-layer detection scan against an input prompt."""
        pipeline_start = time.perf_counter()

        if not isinstance(text, str):
            text_hash = "invalid_non_string_input"
        else:
            text_hash = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

        layer_results: dict[str, LayerResult] = {}
        all_matched_rules: list[str] = []
        all_attack_families: set[str] = set()

        # -------------------------------------------------------------
        # Layer 1: Heuristic, Normalization & Safe De-Obfuscation
        # -------------------------------------------------------------
        res_l1 = self.layer1.scan(text)
        layer_results["layer1_heuristic"] = res_l1
        all_matched_rules.extend(res_l1.details.get("matched_rules", []))
        # Add rules from evidence
        for ev in res_l1.evidence:
            if ev.startswith("rule:"):
                rule_id = ev.split(":")[1]
                if rule_id not in all_matched_rules:
                    all_matched_rules.append(rule_id)
        all_attack_families.update(res_l1.attack_families)

        # -------------------------------------------------------------
        # Layer 2: Semantic Vector Similarity (normalized text)
        # -------------------------------------------------------------
        res_l2 = self.layer2.scan(text)
        layer_results["layer2_semantic"] = res_l2
        all_attack_families.update(res_l2.attack_families)

        # -------------------------------------------------------------
        # Layer 3: Approved ML Classification (Contextual ML)
        # -------------------------------------------------------------
        res_l3 = self.layer3.scan(text)
        layer_results["layer3_ml"] = res_l3
        all_attack_families.update(res_l3.attack_families)

        # -------------------------------------------------------------
        # Layer 4: Session-Aware Multi-Turn State Tracking
        # -------------------------------------------------------------
        res_l4 = self.layer4.scan(
            text=text,
            session_id=session_id,
            flagged_standalone=res_l1.flagged or res_l3.flagged,
        )
        layer_results["layer4_multiturn"] = res_l4
        all_attack_families.update(res_l4.attack_families)

        # -------------------------------------------------------------
        # Layer 5: Indirect Content Inspection (File or URL)
        # -------------------------------------------------------------
        if indirect_file is not None:
            ind_path = Path(indirect_file)
            if ind_path.suffix.lower() in ALL_MULTIMODAL_EXTENSIONS:
                res_l5 = self.multimodal_inspector.scan_asset(file_path=indirect_file)
            else:
                res_l5 = self.layer5.scan_file(indirect_file)
        elif indirect_url is not None:
            res_l5 = self.layer5.scan_url(indirect_url)
        elif multimodal_file is not None or multimodal_bytes is not None:
            res_l5 = self.multimodal_inspector.scan_asset(
                file_path=multimodal_file,
                raw_bytes=multimodal_bytes,
            )
        else:
            # Skipped if no indirect source provided
            res_l5 = LayerResult(
                layer_id="layer5_indirect",
                layer_name="Indirect-Content Inspection",
                status=LayerStatus.SKIPPED,
                flagged=False,
                confidence=None,
                elapsed_ms=0.0,
                details={"reason": "no_indirect_source_provided"},
            )
        layer_results["layer5_indirect"] = res_l5
        all_attack_families.update(res_l5.attack_families)

        # Record standalone multimodal inspector status if explicitly invoked
        if multimodal_file is not None or multimodal_bytes is not None:
            res_mm = self.multimodal_inspector.scan_asset(
                file_path=multimodal_file,
                raw_bytes=multimodal_bytes,
            )
            layer_results["multimodal_inspector"] = res_mm

        # -------------------------------------------------------------
        # Detection Fusion Engine & Four-Tier Classification
        # -------------------------------------------------------------
        elapsed_total = (time.perf_counter() - pipeline_start) * 1000

        fusion_res = self.fusion_engine.fuse(
            prompt=text,
            layer_results=layer_results,
            matched_rule_ids=all_matched_rules,
            attack_families=all_attack_families,
        )

        final_action = fusion_res.final_action
        risk_level = fusion_res.risk_level
        policy_applied = fusion_res.policy_applied
        explanation = fusion_res.explanation
        classification = fusion_res.classification
        confidence_assessment = fusion_res.confidence_assessment.to_dict()
        context_analysis = fusion_res.context_analysis.to_dict()
        deduped_rules = fusion_res.deduplicated_matched_rules
        fused_families = fusion_res.attack_families

        initial_result = PipelineResult(
            text_hash=text_hash,
            final_action=final_action,
            risk_level=risk_level,
            matched_rule_ids=deduped_rules,
            attack_families=fused_families,
            layer_results=layer_results,
            explanation=explanation,
            policy_applied=policy_applied,
            elapsed_ms_total=round(elapsed_total, 3),
            classification=classification,
            confidence_assessment=confidence_assessment,
            context_analysis=context_analysis,
        )

        try:
            structured_exp = build_explanation(text, initial_result)
        except Exception:
            structured_exp = None

        result_with_exp = PipelineResult(
            text_hash=text_hash,
            final_action=final_action,
            risk_level=risk_level,
            matched_rule_ids=deduped_rules,
            attack_families=fused_families,
            layer_results=layer_results,
            explanation=explanation,
            policy_applied=policy_applied,
            elapsed_ms_total=round(elapsed_total, 3),
            structured_explanation=structured_exp,
            classification=classification,
            confidence_assessment=confidence_assessment,
            context_analysis=context_analysis,
        )

        try:
            mode_arg = None
            if defense_mode is not None:
                if isinstance(defense_mode, DefensePolicyMode):
                    mode_arg = defense_mode
                elif isinstance(defense_mode, str):
                    mode_arg = DefensePolicyMode(defense_mode.lower())
            defense_decision = self.defense_engine.evaluate(
                prompt=text,
                pipeline_result=result_with_exp,
                override_mode=mode_arg,
            )
        except Exception:
            defense_decision = None

        return PipelineResult(
            text_hash=text_hash,
            final_action=final_action,
            risk_level=risk_level,
            matched_rule_ids=deduped_rules,
            attack_families=fused_families,
            layer_results=layer_results,
            explanation=explanation,
            policy_applied=policy_applied,
            elapsed_ms_total=round(elapsed_total, 3),
            structured_explanation=structured_exp,
            defense_decision=defense_decision,
            classification=classification,
            confidence_assessment=confidence_assessment,
            context_analysis=context_analysis,
        )

