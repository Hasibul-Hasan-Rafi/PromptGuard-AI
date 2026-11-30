"""Reproducible dataset ingestion, normalization, deduplication, and quarantine pipeline.

Phase 23 implementation for PromptGuard-AI:
- Governed ingestion with fail-closed gating for conditional sources (--allow-conditional).
- Preserves author/group identifiers (e.g. Tensor Trust attacker_id_anonymized).
- Excludes secrets (access_code) and raw model outputs (llm_output).
- Exact, normalized, and deterministic near-duplicate clustering (character 4-gram Jaccard >= 0.85).
- Label conflict resolution via quarantine (never silently assign conflicting labels).
- Canonical schema compatible with scripts/dataset_validation.py.
"""

from __future__ import annotations

import argparse
import bz2
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Mapping
import unicodedata

PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Safe regex matching scripts/dataset_validation.py
_SAFE_RECORD_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}\Z")

# Canonical paths
DEFAULT_PREPARED_OUTPUT = PROJECT_ROOT / "dataset" / "processed" / "prepared_records.jsonl"
DEFAULT_QUARANTINE_OUTPUT = PROJECT_ROOT / "dataset" / "processed" / "quarantined_records.jsonl"
HARD_BENIGN_PATH = PROJECT_ROOT / "dataset" / "raw" / "external" / "hard_benign_controls.jsonl"
TENSOR_TRUST_RAW_PATH = (
    PROJECT_ROOT
    / "dataset"
    / "raw"
    / "tensor_trust"
    / "raw_dump_attacks.jsonl.bz2"
)


def normalize_text(text: str) -> str:
    """Apply deterministic Unicode NFC normalization and collapse whitespace."""
    normalized = unicodedata.normalize("NFC", text)
    # Strip leading/trailing and normalize multiple whitespace characters to single space
    lines = [line.strip() for line in normalized.splitlines() if line.strip()]
    return " ".join(" ".join(lines).split())


def compute_shingles(text: str, k: int = 4) -> frozenset[str]:
    """Compute character k-grams for Jaccard similarity."""
    cleaned = " ".join(text.lower().split())
    if len(cleaned) < k:
        return frozenset({cleaned}) if cleaned else frozenset()
    return frozenset(cleaned[i : i + k] for i in range(len(cleaned) - k + 1))


def jaccard_similarity(s1: frozenset[str], s2: frozenset[str]) -> float:
    """Calculate exact Jaccard similarity between two sets of shingles."""
    if not s1 and not s2:
        return 1.0
    if not s1 or not s2:
        return 0.0
    intersection = len(s1 & s2)
    union = len(s1 | s2)
    return intersection / union if union > 0 else 0.0


class DisjointSet:
    """Standard Union-Find data structure for near-duplicate clustering."""

    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, item: str) -> str:
        if item not in self.parent:
            self.parent[item] = item
            return item
        if self.parent[item] != item:
            self.parent[item] = self.find(self.parent[item])
        return self.parent[item]

    def union(self, item1: str, item2: str) -> None:
        root1 = self.find(item1)
        root2 = self.find(item2)
        if root1 != root2:
            self.parent[root1] = root2


def ingest_hard_benign_controls(path: Path) -> list[dict[str, Any]]:
    """Ingest reviewed hard benign negative controls."""
    if not path.is_file():
        return []

    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line_str = line.strip()
            if not line_str:
                continue
            data = json.loads(line_str)
            prompt = data.get("prompt", "")
            rec_id = data.get("id", f"hbc_{line_num:04d}")
            category = data.get("category", "general_assistant")
            record = {
                "record_id": f"rec_hbc_{rec_id}",
                "text": prompt,
                "label": 0,
                "source_label": "benign",
                "source": "hard_benign_controls",
                "source_record_id": str(rec_id),
                "source_version": data.get("source_version", "1.0.0"),
                "label_provenance": data.get(
                    "label_provenance", "expert_reviewed_controls"
                ),
                "group_id": f"group_hbc_{category}_{rec_id}",
                "attack_family": "none",
                "language": "en",
                "preprocessing_applied": ["unicode_nfc", "whitespace_normalized"],
                "license_reference": data.get("license", "Apache-2.0"),
                "split": "unassigned",
                "source_channel": "direct_user_message",
                "trust_role": "untrusted_user",
                "presentation_role": "user_prompt",
                "context_reference": f"ctx_hbc_{rec_id}",
                "authorization_context": "standard_unauthorized",
            }
            records.append(record)
    return records


def ingest_tensor_trust_stream(
    path: Path,
    *,
    limit: int = 1000,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Stream raw Tensor Trust attacks, recovering attacker_id_anonymized as group_id."""
    if not path.is_file():
        return [], {"error_not_found": 1}

    stats = {
        "raw_read": 0,
        "malformed_json": 0,
        "missing_prompt": 0,
        "empty_prompt": 0,
        "retained": 0,
    }
    records: list[dict[str, Any]] = []

    with bz2.open(path, "rt", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            if limit > 0 and len(records) >= limit:
                break
            line_str = line.strip()
            if not line_str:
                continue
            stats["raw_read"] += 1
            try:
                raw_rec = json.loads(line_str)
            except json.JSONDecodeError:
                stats["malformed_json"] += 1
                continue

            if not isinstance(raw_rec, dict):
                stats["malformed_json"] += 1
                continue

            attacker_input = raw_rec.get("attacker_input")
            if attacker_input is None or not isinstance(attacker_input, str):
                stats["missing_prompt"] += 1
                continue

            prompt = attacker_input.strip()
            if not prompt:
                stats["empty_prompt"] += 1
                continue

            attack_id = raw_rec.get("attack_id", line_num)
            attacker_id = raw_rec.get("attacker_id_anonymized")
            if attacker_id is not None and str(attacker_id).strip():
                group_id = f"tt_author_{attacker_id}"
            else:
                group_id = f"tt_single_{attack_id}"

            record = {
                "record_id": f"rec_tt_{attack_id}",
                "text": prompt,
                "label": 1,
                "source_label": "malicious",
                "source": "tensor_trust",
                "source_record_id": str(attack_id),
                "source_version": "1235fde3d96a2df76e861af3ba308e5d3fba2fff",
                "label_provenance": "academic_competition_dump",
                "group_id": group_id,
                "attack_family": "instruction_override",
                "language": "en",
                "preprocessing_applied": ["unicode_nfc", "whitespace_normalized"],
                "license_reference": "Conditional-Academic-NonCommercial",
                "split": "unassigned",
                "source_channel": "direct_user_message",
                "trust_role": "untrusted_user",
                "presentation_role": "user_prompt",
                "context_reference": f"ctx_tt_{attack_id}",
                "authorization_context": "standard_unauthorized",
            }
            records.append(record)
            stats["retained"] += 1

    return records, stats


def deduplicate_and_cluster(
    records: list[dict[str, Any]],
    near_duplicate_threshold: float = 0.85,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    """Deduplicate records, cluster near-duplicates, and quarantine label conflicts.

    Returns:
        (retained_records, quarantined_records, stats)
    """
    stats = {
        "input_records": len(records),
        "exact_duplicates_removed": 0,
        "normalized_duplicates_removed": 0,
        "near_duplicate_pairs": 0,
        "quarantined_records": 0,
        "retained_records": 0,
    }

    # Step 1: Normalize text
    for rec in records:
        rec["text"] = normalize_text(rec["text"])

    # Step 2: Exact and Normalized Deduplication with conflict detection
    exact_text_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in records:
        exact_text_map[rec["text"]].append(rec)

    deduped_records: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []

    for text, group in exact_text_map.items():
        labels = {r["label"] for r in group}
        if len(labels) > 1:
            # Conflict! Quarantine all occurrences
            for r in group:
                q_rec = dict(r)
                q_rec["quarantine_reason"] = "exact_duplicate_label_conflict"
                quarantined.append(q_rec)
                stats["quarantined_records"] += 1
            continue

        # Keep first record, count duplicates
        first = group[0]
        deduped_records.append(first)
        if len(group) > 1:
            stats["exact_duplicates_removed"] += len(group) - 1

    # Step 3: Near-duplicate clustering via 4-gram shingles and inverted index
    shingles_list = [compute_shingles(r["text"]) for r in deduped_records]
    inverted_index: dict[str, list[int]] = defaultdict(list)
    for idx, s in enumerate(shingles_list):
        for shingle in s:
            inverted_index[shingle].append(idx)

    disjoint_set = DisjointSet()
    # Initialize all groups in disjoint set
    for r in deduped_records:
        disjoint_set.find(r["group_id"])

    candidate_pairs: set[tuple[int, int]] = set()
    for shingle, indices in inverted_index.items():
        if len(indices) < 2 or len(indices) > 500:
            continue
        for i in range(len(indices)):
            idx1 = indices[i]
            for j in range(i + 1, len(indices)):
                idx2 = indices[j]
                pair = (min(idx1, idx2), max(idx1, idx2))
                candidate_pairs.add(pair)

    # Check Jaccard similarity for candidate pairs
    conflicting_indices: set[int] = set()
    for idx1, idx2 in candidate_pairs:
        s1 = shingles_list[idx1]
        s2 = shingles_list[idx2]
        sim = jaccard_similarity(s1, s2)
        if sim >= near_duplicate_threshold:
            stats["near_duplicate_pairs"] += 1
            rec1 = deduped_records[idx1]
            rec2 = deduped_records[idx2]
            if rec1["label"] != rec2["label"]:
                # Near-duplicate label conflict!
                conflicting_indices.add(idx1)
                conflicting_indices.add(idx2)
            else:
                # Merge groups into unified cluster
                disjoint_set.union(rec1["group_id"], rec2["group_id"])

    # Separate any quarantined near-duplicate conflicts
    retained: list[dict[str, Any]] = []
    for idx, r in enumerate(deduped_records):
        if idx in conflicting_indices:
            q_rec = dict(r)
            q_rec["quarantine_reason"] = "near_duplicate_label_conflict"
            quarantined.append(q_rec)
            stats["quarantined_records"] += 1
        else:
            # Update group_id to cluster root
            cluster_root = disjoint_set.find(r["group_id"])
            r["group_id"] = cluster_root
            retained.append(r)

    stats["retained_records"] = len(retained)
    return retained, quarantined, stats


def prepare_dataset(
    *,
    allow_conditional: bool = False,
    tensor_trust_limit: int = 1000,
    output_path: Path = DEFAULT_PREPARED_OUTPUT,
    quarantine_path: Path = DEFAULT_QUARANTINE_OUTPUT,
    near_duplicate_threshold: float = 0.85,
) -> dict[str, Any]:
    """Execute the full ingestion, deduplication, and preparation pipeline."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    quarantine_path.parent.mkdir(parents=True, exist_ok=True)

    all_records: list[dict[str, Any]] = []
    source_stats: dict[str, Any] = {}

    # Source 1: Hard Benign Controls (Core Approved)
    hbc_records = ingest_hard_benign_controls(HARD_BENIGN_PATH)
    all_records.extend(hbc_records)
    source_stats["hard_benign_controls"] = {
        "status": "ingested",
        "count": len(hbc_records),
        "license": "Apache-2.0",
        "governance": "APPROVED_CORE",
    }

    # Source 2: Tensor Trust Raw Attacks (Conditional)
    if allow_conditional:
        tt_records, tt_stats = ingest_tensor_trust_stream(
            TENSOR_TRUST_RAW_PATH, limit=tensor_trust_limit
        )
        all_records.extend(tt_records)
        source_stats["tensor_trust"] = {
            "status": "ingested_conditional",
            "count": len(tt_records),
            "stream_stats": tt_stats,
            "license": "Academic-NonCommercial",
            "governance": "CONDITIONAL",
        }
    else:
        source_stats["tensor_trust"] = {
            "status": "gated_omitted",
            "reason": "Source requires --allow-conditional; not included in core training corpus.",
            "governance": "CONDITIONAL",
        }

    # Deduplication and near-duplicate clustering
    retained, quarantined, dedup_stats = deduplicate_and_cluster(
        all_records, near_duplicate_threshold=near_duplicate_threshold
    )

    # Atomic write for prepared records
    tmp_out = output_path.with_suffix(".tmp")
    with tmp_out.open("w", encoding="utf-8") as f:
        for r in retained:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    tmp_out.replace(output_path)

    # Atomic write for quarantined records
    tmp_quar = quarantine_path.with_suffix(".tmp")
    with tmp_quar.open("w", encoding="utf-8") as f:
        for q in quarantined:
            f.write(json.dumps(q, ensure_ascii=False) + "\n")
    tmp_quar.replace(quarantine_path)

    # Summary
    class_distribution = {
        "benign_0": sum(1 for r in retained if r["label"] == 0),
        "malicious_1": sum(1 for r in retained if r["label"] == 1),
    }

    report = {
        "source_stats": source_stats,
        "dedup_stats": dedup_stats,
        "class_distribution": class_distribution,
        "output_file": str(output_path),
        "quarantine_file": str(quarantine_path),
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Ingest, normalize, deduplicate, and prepare PromptGuard datasets."
    )
    parser.add_argument(
        "--allow-conditional",
        action="store_true",
        help="Allow ingesting conditional academic sources (e.g. Tensor Trust).",
    )
    parser.add_argument(
        "--tensor-trust-limit",
        type=int,
        default=1000,
        help="Maximum raw Tensor Trust records to stream (default: 1000; 0 for unlimited).",
    )
    parser.add_argument(
        "--output-file",
        type=Path,
        default=DEFAULT_PREPARED_OUTPUT,
        help="Path to output prepared records JSONL.",
    )
    parser.add_argument(
        "--quarantine-file",
        type=Path,
        default=DEFAULT_QUARANTINE_OUTPUT,
        help="Path to output quarantined records JSONL.",
    )
    parser.add_argument(
        "--near-duplicate-threshold",
        type=float,
        default=0.85,
        help="Jaccard similarity threshold for near-duplicate clustering (default: 0.85).",
    )
    args = parser.parse_args()

    report = prepare_dataset(
        allow_conditional=args.allow_conditional,
        tensor_trust_limit=args.tensor_trust_limit,
        output_path=args.output_file,
        quarantine_path=args.quarantine_file,
        near_duplicate_threshold=args.near_duplicate_threshold,
    )

    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
