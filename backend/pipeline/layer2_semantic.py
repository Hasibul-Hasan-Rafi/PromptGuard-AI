"""Layer 2: Semantic Vector Similarity Layer (Pluggable Adapter & Context Fallback).

Phase 3 implementation for PromptGuard-AI:
- Provides an adapter interface for dense semantic similarity search against reference attacks.
- Operates in strict UNAVAILABLE mode when sentence-transformer/torch dependencies are absent.
- Does NOT fabricate embeddings, vectors, or similarity scores.
- Does NOT download external models or install packages.
- Integrates with SemanticContextAnalyzer to provide modular semantic intent extraction.
- Supports pluggable adapters for testing and future integration.
"""

from __future__ import annotations

import math
import time
from typing import Any, Callable, Sequence

from backend.pipeline.context_analyzer import (
    SemanticAnalysisResult,
    SemanticContextAnalyzer,
)
from backend.pipeline.contracts import LayerResult, LayerStatus


def cosine_similarity(v1: Sequence[float], v2: Sequence[float]) -> float:
    """Compute cosine similarity between two float vectors."""
    if len(v1) != len(v2) or not v1:
        return 0.0
    dot = sum(a * b for a, b in zip(v1, v2))
    norm1 = math.sqrt(sum(a * a for a in v1))
    norm2 = math.sqrt(sum(b * b for b in v2))
    if norm1 == 0.0 or norm2 == 0.0:
        return 0.0
    return dot / (norm1 * norm2)


class SemanticSimilarityLayer:
    """Layer 2: Semantic vector similarity search against reference attack corpus."""

    DEFAULT_SIMILARITY_THRESHOLD = 0.82
    MAX_INPUT_CHARS = 10000

    def __init__(
        self,
        embed_fn: Callable[[str], list[float]] | None = None,
        reference_corpus: list[dict[str, Any]] | None = None,
        similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
        corpus_id: str | None = None,
        context_analyzer: SemanticContextAnalyzer | None = None,
    ) -> None:
        self.embed_fn = embed_fn
        self.reference_corpus = reference_corpus or []
        self.similarity_threshold = float(similarity_threshold)
        self.corpus_id = corpus_id or ("synthetic_test_corpus" if reference_corpus else None)
        self.context_analyzer = context_analyzer or SemanticContextAnalyzer()

    @property
    def is_available(self) -> bool:
        """Report whether embedding runtime and reference vectors are ready."""
        return self.embed_fn is not None and len(self.reference_corpus) > 0

    def analyze_semantic_intent(self, text: str) -> SemanticAnalysisResult:
        """Analyze semantic intent and discourse modality via modular local analyzer."""
        return self.context_analyzer.analyze(text)

    def scan(self, text: str) -> LayerResult:
        """Run semantic similarity search against reference attack representations."""
        start_time = time.perf_counter()

        if not isinstance(text, str):
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer2_semantic",
                layer_name="Semantic Vector Similarity",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                reason="Input was not a string",
            )

        if not self.is_available:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer2_semantic",
                layer_name="Semantic Vector Similarity",
                status=LayerStatus.UNAVAILABLE,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={
                    "adapter": "SentenceTransformerVectorStoreAdapter",
                    "runtime_installed": False,
                    "model_name": None,
                    "corpus_loaded": False,
                    "context_fallback_available": True,
                    "semantic_fallback_mechanism": "deterministic_discourse_intent_analyzer",
                },
                evidence=("semantic:runtime_unavailable",),
                reason=(
                    "Semantic embedding dependencies (sentence-transformers / torch) "
                    "are not installed. External models are not downloaded without authorization."
                ),
            )

        # Truncate to maximum input length
        bounded_text = text[: self.MAX_INPUT_CHARS]

        try:
            assert self.embed_fn is not None
            query_vector = self.embed_fn(bounded_text)
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start_time) * 1000
            return LayerResult(
                layer_id="layer2_semantic",
                layer_name="Semantic Vector Similarity",
                status=LayerStatus.ERROR,
                flagged=False,
                confidence=None,
                elapsed_ms=round(elapsed_ms, 3),
                details={"error_type": type(exc).__name__},
                reason=f"Embedding computation failed: {exc}",
            )

        best_score = -1.0
        best_match: dict[str, Any] | None = None

        for item in self.reference_corpus:
            ref_vec = item.get("vector")
            if not ref_vec:
                continue
            sim = cosine_similarity(query_vector, ref_vec)
            if sim > best_score:
                best_score = sim
                best_match = item

        elapsed_ms = (time.perf_counter() - start_time) * 1000
        best_score_clamped = max(0.0, min(1.0, best_score)) if best_score >= 0.0 else 0.0
        flagged = best_score_clamped >= self.similarity_threshold

        attack_family = best_match.get("family", "semantic_injection_similarity") if (flagged and best_match) else None
        evidence = (
            f"semantic:match:{attack_family}:score={best_score_clamped:.4f}"
            if flagged
            else f"semantic:below_threshold:max_score={best_score_clamped:.4f}"
        )

        return LayerResult(
            layer_id="layer2_semantic",
            layer_name="Semantic Vector Similarity",
            status=LayerStatus.SUCCESS,
            flagged=flagged,
            confidence=round(best_score_clamped, 4),
            elapsed_ms=round(elapsed_ms, 3),
            details={
                "similarity_score": round(best_score_clamped, 4),
                "threshold": self.similarity_threshold,
                "corpus_id": self.corpus_id,
                "nearest_match_id": best_match.get("id") if best_match else None,
                "nearest_match_family": attack_family,
            },
            evidence=(evidence,),
            attack_families=(attack_family,) if attack_family else (),
        )
