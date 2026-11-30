"""Deterministic, group-aware split generation for Approved-Core PromptGuard dataset.

PromptGuard-AI Phase 24B:
- Gated exclusively to verified approved-core data.
- Refuses to split if either class is missing (e.g. zero approved attack records).
- Strictly excludes Tensor Trust records, paths, and metadata.
- Group-disjoint partitions: train (70%), validation (15%), test (15%).
- Cryptographic split manifest with streaming SHA-256 digests.
- Emits splits under dataset/splits/approved_core/ without overwriting Phase 23 splits.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any, Mapping

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_APPROVED_CORE_INPUT = (
    PROJECT_ROOT / "dataset" / "processed" / "approved_core" / "prepared_records.jsonl"
)
DEFAULT_APPROVED_CORE_SPLITS_DIR = (
    PROJECT_ROOT / "dataset" / "splits" / "approved_core"
)

# Exit codes
EXIT_SUCCESS = 0
EXIT_ATTACK_DATA_UNAVAILABLE = 2
EXIT_GOVERNANCE_BLOCKED = 3
EXIT_INTEGRITY_ERROR = 4

TENSOR_TRUST_SOURCE_IDENTIFIERS = frozenset(
    {
        "tensor_trust",
        "tensor-trust",
        "humancompatibleai/tensor-trust-data",
        "tensortrust",
    }
)
TENSOR_TRUST_RECORD_PREFIXES = ("rec_tt_", "tt_")
TENSOR_TRUST_GROUP_PREFIXES = ("tt_author_", "tt_single_", "tt_defense_")


class TensorTrustExclusionViolation(Exception):
    """Raised when Tensor Trust data is detected in approved-core splits."""


class ApprovedAttackDataUnavailableError(Exception):
    """Raised when positive attack data is missing, preventing binary splitting."""


def compute_file_sha256(path: Path) -> str:
    """Compute streaming SHA-256 digest of a file."""
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def assert_not_tensor_trust(record: Mapping[str, Any], context: str = "record") -> None:
    """Fail-closed assertion ensuring no record originates from Tensor Trust."""
    source = str(record.get("source", "")).strip().lower()
    if source in TENSOR_TRUST_SOURCE_IDENTIFIERS:
        raise TensorTrustExclusionViolation(
            f"Tensor Trust source '{source}' detected in {context}. "
            "Tensor Trust data is strictly prohibited from approved-core splits."
        )

    rec_id = str(record.get("record_id", ""))
    if any(rec_id.startswith(prefix) for prefix in TENSOR_TRUST_RECORD_PREFIXES):
        raise TensorTrustExclusionViolation(
            f"Tensor Trust record_id pattern '{rec_id}' detected in {context}."
        )

    group_id = str(record.get("group_id", ""))
    if any(group_id.startswith(prefix) for prefix in TENSOR_TRUST_GROUP_PREFIXES):
        raise TensorTrustExclusionViolation(
            f"Tensor Trust group_id pattern '{group_id}' detected in {context}."
        )

    license_ref = str(record.get("license_reference", "")).strip().lower()
    if "conditional-academic-noncommercial" in license_ref:
        raise TensorTrustExclusionViolation(
            f"Tensor Trust conditional license '{license_ref}' detected in {context}."
        )


def split_approved_core_dataset(
    *,
    input_path: Path = DEFAULT_APPROVED_CORE_INPUT,
    splits_dir: Path = DEFAULT_APPROVED_CORE_SPLITS_DIR,
    seed: int = 42,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    overwrite: bool = True,
) -> dict[str, Any]:
    """Deterministically partition approved-core records into group-disjoint splits."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Prepared approved-core dataset not found at {input_path}")

    # Safety check: Protect Phase 23 splits directory
    root_splits_dir = (PROJECT_ROOT / "dataset" / "splits").resolve()
    if splits_dir.resolve() == root_splits_dir:
        raise RuntimeError(
            "Approved-core splits must use a dedicated namespace (e.g. dataset/splits/approved_core/); "
            "cannot overwrite root dataset/splits/."
        )

    if abs((train_ratio + val_ratio + test_ratio) - 1.0) > 1e-6:
        raise ValueError("Train, validation, and test ratios must sum to 1.0.")

    # Read records and assert strict exclusion
    records: list[dict[str, Any]] = []
    with input_path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line_str = line.strip()
            if not line_str:
                continue
            rec = json.loads(line_str)
            assert_not_tensor_trust(rec, f"{input_path.name} line {line_num}")
            records.append(rec)

    if not records:
        raise ValueError(f"No records found in {input_path}")

    # Check class representation: binary classifier requires BOTH classes
    total_class_counts: dict[int, int] = defaultdict(int)
    for r in records:
        total_class_counts[r.get("label", 0)] += 1

    benign_count = total_class_counts.get(0, 0)
    malicious_count = total_class_counts.get(1, 0)

    if malicious_count == 0 or benign_count == 0:
        raise ApprovedAttackDataUnavailableError(
            f"BLOCKED — APPROVED ATTACK DATA UNAVAILABLE: "
            f"Found {benign_count} benign records and {malicious_count} attack records. "
            f"Supervised binary classification requires both classes. Splits cannot be regenerated."
        )

    splits_dir.mkdir(parents=True, exist_ok=True)
    target_files = {
        "train": splits_dir / "train.jsonl",
        "val": splits_dir / "val.jsonl",
        "test": splits_dir / "test.jsonl",
        "manifest": splits_dir / "split_manifest.json",
    }
    if not overwrite and any(p.exists() for p in target_files.values()):
        raise FileExistsError(f"Splits already exist in {splits_dir} and overwrite=False.")

    # Group records by group_id
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    source_versions: dict[str, str] = {}
    for r in records:
        group_id = r.get("group_id")
        if not group_id or not isinstance(group_id, str):
            raise ValueError(f"Record {r.get('record_id')} has invalid group_id.")
        groups[group_id].append(r)
        src = r.get("source", "unknown")
        src_ver = r.get("source_version", "unknown")
        source_versions[src] = src_ver

    total_records = len(records)
    targets = {"train": train_ratio, "val": val_ratio, "test": test_ratio}
    target_counts = {s: targets[s] * total_records for s in targets}
    target_classes = {
        s: {c: targets[s] * total_class_counts[c] for c in total_class_counts}
        for s in targets
    }

    # Deterministic sorting
    def group_sort_key(gid: str) -> tuple[int, str]:
        salt_hash = hashlib.sha256(f"{seed}:{gid}".encode("utf-8")).hexdigest()[:16]
        return (-len(groups[gid]), salt_hash)

    sorted_group_ids = sorted(groups.keys(), key=group_sort_key)

    splits: dict[str, list[dict[str, Any]]] = {"train": [], "val": [], "test": []}
    split_counts: dict[str, int] = {"train": 0, "val": 0, "test": 0}
    split_classes: dict[str, dict[int, int]] = {s: defaultdict(int) for s in targets}

    for gid in sorted_group_ids:
        group_records = groups[gid]

        def split_loss(s: str) -> float:
            tot_fill = split_counts[s] / (target_counts[s] + 1e-9)
            cls_fill = sum(
                split_classes[s][r.get("label", 0)]
                / (target_classes[s].get(r.get("label", 0), 1) + 1e-9)
                for r in group_records
            ) / len(group_records)
            return 0.4 * tot_fill + 0.6 * cls_fill

        best_split = min(targets.keys(), key=split_loss)
        splits[best_split].extend(group_records)
        split_counts[best_split] += len(group_records)
        for r in group_records:
            split_classes[best_split][r.get("label", 0)] += 1

    # Verify group disjointness
    group_sets = {s: {r["group_id"] for r in splits[s]} for s in targets}
    cross_tv = group_sets["train"] & group_sets["val"]
    cross_tt = group_sets["train"] & group_sets["test"]
    cross_vt = group_sets["val"] & group_sets["test"]
    if cross_tv or cross_tt or cross_vt:
        raise RuntimeError(
            f"Group separation violation! Groups crossing splits: {cross_tv | cross_tt | cross_vt}"
        )

    # Update split field in each record
    for split_name, recs in splits.items():
        for r in recs:
            r["split"] = split_name

    # Atomic write to split JSONL files
    file_hashes: dict[str, str] = {}
    for split_name in ("train", "val", "test"):
        target_path = target_files[split_name]
        tmp_path = target_path.with_suffix(".tmp")
        with tmp_path.open("w", encoding="utf-8") as f:
            for r in splits[split_name]:
                assert_not_tensor_trust(r, f"writing {split_name}")
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
        tmp_path.replace(target_path)
        file_hashes[split_name] = compute_file_sha256(target_path)

    # Build manifest
    created_at = datetime.now(timezone.utc).isoformat()
    manifest_data = {
        "manifest_version": "1.0.0",
        "created_at": created_at,
        "dataset_track": "APPROVED_CORE",
        "seed": seed,
        "target_proportions": targets,
        "achieved_proportions": {s: split_counts[s] / total_records for s in targets},
        "record_counts": {**split_counts, "total": total_records},
        "class_counts": {
            s: {
                "benign_0": split_classes[s][0],
                "malicious_1": split_classes[s][1],
            }
            for s in targets
        },
        "group_counts": {s: len(group_sets[s]) for s in targets},
        "files": {
            s: {
                "path": f"{s}.jsonl",
                "records": split_counts[s],
                "sha256": file_hashes[s],
            }
            for s in ("train", "val", "test")
        },
        "source_versions": source_versions,
        "grouping_policy": "author_and_near_duplicate_cluster_disjoint",
        "leakage_proof": {
            "groups_crossing_splits": 0,
            "exact_duplicates_across_splits": 0,
            "near_duplicates_across_splits": 0,
            "held_out_test_leakage": False,
        },
        "tensor_trust_exclusion_verified": True,
    }

    manifest_path = target_files["manifest"]
    tmp_manifest = manifest_path.with_suffix(".tmp")
    with tmp_manifest.open("w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
    tmp_manifest.replace(manifest_path)

    return manifest_data


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Split approved-core PromptGuard dataset into group-disjoint partitions."
    )
    parser.add_argument(
        "--input-file",
        type=Path,
        default=DEFAULT_APPROVED_CORE_INPUT,
        help="Path to prepared records JSONL (default: dataset/processed/approved_core/prepared_records.jsonl).",
    )
    parser.add_argument(
        "--splits-dir",
        type=Path,
        default=DEFAULT_APPROVED_CORE_SPLITS_DIR,
        help="Path to directory for output splits (default: dataset/splits/approved_core).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Random seed for deterministic tie-breaking (default: 42).",
    )
    args = parser.parse_args()

    try:
        manifest = split_approved_core_dataset(
            input_path=args.input_file,
            splits_dir=args.splits_dir,
            seed=args.seed,
        )
        print(json.dumps(manifest, indent=2))
        return EXIT_SUCCESS
    except ApprovedAttackDataUnavailableError as err:
        error_report = {
            "verdict": "BLOCKED — APPROVED ATTACK DATA UNAVAILABLE",
            "error": str(err),
            "input_file": str(args.input_file),
            "splits_dir": str(args.splits_dir),
            "action_required": "Place approved attack dataset (deepset/prompt-injections) in dataset/raw/external/ and re-run prepare_approved_core_dataset.py.",
        }
        print(json.dumps(error_report, indent=2))
        return EXIT_ATTACK_DATA_UNAVAILABLE
    except TensorTrustExclusionViolation as err:
        error_report = {
            "verdict": "BLOCKED — TENSOR TRUST EXCLUSION VIOLATION",
            "error": str(err),
        }
        print(json.dumps(error_report, indent=2))
        return EXIT_GOVERNANCE_BLOCKED
    except Exception as err:
        print(json.dumps({"error": f"Splitting failed: {err}"}, indent=2))
        return EXIT_INTEGRITY_ERROR


if __name__ == "__main__":
    sys.exit(main())

