"""PromptGuard-AI Five-Layer Prompt Injection Detection Pipeline Package.

Phase 27 implementation.
"""

from __future__ import annotations

from backend.pipeline.active_learning import (
    ActiveLearningCandidate,
    ActiveLearningQueue,
    CandidateDisposition,
    CandidateReason,
    get_global_active_learning_queue,
)
from backend.pipeline.contracts import (
    LayerResult,
    LayerStatus,
    PipelineAction,
    PipelineResult,
    RiskLevel,
    SecurityClassification,
)
from backend.pipeline.defense import (
    ActiveDefenseEngine,
    DefenseAction,
    DefenseDecision,
    DefensePolicyMode,
    DefenseStatus,
    ForwardingStatus,
)
from backend.pipeline.detection_fusion import (
    ConfidenceAssessment,
    ContextAnalysis,
    DetectionFusionEngine,
    FusionResult,
    MULTILINGUAL_PARAPHRASE_PATTERN,
    SENSITIVE_DATA_EXTRACTION_PATTERN,
)
from backend.pipeline.event_store import (
    EventStore,
    SecurityEvent,
    get_global_event_store,
)
from backend.pipeline.explanation import (
    AttackFamilyAttribution,
    ClassificationMethod,
    EvidenceItem,
    ExplanationStatus,
    LayerStatusInfo,
    RiskExplanation,
    StructuredExplanation,
    build_explanation,
)
from backend.pipeline.feedback import (
    FeedbackLabel,
    FeedbackManager,
    FeedbackRecord,
    get_global_feedback_manager,
)
from backend.pipeline.layer1_heuristic import HeuristicDeobfuscationLayer
from backend.pipeline.layer2_semantic import SemanticSimilarityLayer, cosine_similarity
from backend.pipeline.layer3_ml import ContextualMLLayer
from backend.pipeline.layer4_multiturn import MultiTurnTracker
from backend.pipeline.layer5_indirect import (
    IndirectContentInspector,
    validate_url_safety,
)
from backend.pipeline.orchestrator import FiveLayerPipeline
from backend.pipeline.output_guardrails import (
    OutputGuardrailChecker,
    OutputGuardrailResult,
    OutputGuardrailStatus,
)
from backend.pipeline.red_team import (
    AUTHORITATIVE_CASES,
    EXPANDED_RED_TEAM_CASES,
    ExpandedRedTeamCategory,
    PHASE6_ADDITIONAL_CASES,
    RedTeamCase,
    RedTeamCaseResult,
    RedTeamCategory,
    RedTeamHarness,
    RedTeamRunSummary,
)
from backend.pipeline.structural_detectors import (
    STRUCTURAL_RULES,
    STRUCTURAL_RULE_CATALOG,
    StructuralFinding,
    StructuralSecurityDetector,
    detect_command_injection,
    detect_path_traversal,
    detect_sql_injection,
    detect_xss_injection,
    scan_structural_security,
)

__all__ = [
    "AUTHORITATIVE_CASES",
    "ActiveDefenseEngine",
    "ActiveLearningCandidate",
    "ActiveLearningQueue",
    "AttackFamilyAttribution",
    "CandidateDisposition",
    "CandidateReason",
    "ClassificationMethod",
    "ConfidenceAssessment",
    "ContextAnalysis",
    "ContextualMLLayer",
    "DefenseAction",
    "DefenseDecision",
    "DefensePolicyMode",
    "DefenseStatus",
    "DetectionFusionEngine",
    "EXPANDED_RED_TEAM_CASES",
    "EventStore",
    "EvidenceItem",
    "ExpandedRedTeamCategory",
    "ExplanationStatus",
    "FeedbackLabel",
    "FeedbackManager",
    "FeedbackRecord",
    "FiveLayerPipeline",
    "ForwardingStatus",
    "FusionResult",
    "HeuristicDeobfuscationLayer",
    "IndirectContentInspector",
    "LayerResult",
    "LayerStatus",
    "LayerStatusInfo",
    "MULTILINGUAL_PARAPHRASE_PATTERN",
    "MultiTurnTracker",
    "OutputGuardrailChecker",
    "OutputGuardrailResult",
    "OutputGuardrailStatus",
    "PHASE6_ADDITIONAL_CASES",
    "PipelineAction",
    "PipelineResult",
    "RedTeamCase",
    "RedTeamCaseResult",
    "RedTeamCategory",
    "RedTeamHarness",
    "RedTeamRunSummary",
    "RiskExplanation",
    "RiskLevel",
    "SENSITIVE_DATA_EXTRACTION_PATTERN",
    "SecurityClassification",
    "SecurityEvent",
    "SemanticSimilarityLayer",
    "STRUCTURAL_RULES",
    "STRUCTURAL_RULE_CATALOG",
    "StructuralFinding",
    "StructuralSecurityDetector",
    "StructuredExplanation",
    "build_explanation",
    "cosine_similarity",
    "detect_command_injection",
    "detect_path_traversal",
    "detect_sql_injection",
    "detect_xss_injection",
    "get_global_active_learning_queue",
    "get_global_event_store",
    "get_global_feedback_manager",
    "scan_structural_security",
    "validate_url_safety",
]

