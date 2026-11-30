"""Validation script for Approved-Core PromptGuard dataset and splits.

PromptGuard-AI Phase 24B:
- Validates schema, field completeness, and context metadata.
- Enforces strict Tensor Trust exclusion (zero Tensor Trust records permitted).
- Checks source governance and approved licensing status.
- Evaluates cross-split leakage and cryptographic manifest integrity.
- Never echoes raw prompt payloads in logs or reports.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.dataset_validation import (
    ValidationPolicy,
    canonical_validation_policy,
    report_as_dict,
    validate_records,
)

DEFAULT_PROCESSED_FILE = (
    PROJECT_ROOT / "dataset" / "processed" / "approved_core" / "prepared_records.jsonl"
)
DEFAULT_SPLITS_DIR = PROJECT_ROOT / "dataset" / "splits" / "approved_core"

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


def compute_file_sha256(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def audit_tensor_trust_exclusion(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Audit records for any Tensor Trust contamination."""
    violations: list[str] = []
    tensor_trust_count = 0

    for idx, r in enumerate(records, start=1):
        rec_id = str(r.get("record_id", f"row_{idx}"))
        source = str(r.get("source", "")).strip().lower()
        group_id = str(r.get("group_id", ""))
        license_ref = str(r.get("license_reference", "")).strip().lower()

        is_tt = False
        if source in TENSOR_TRUST_SOURCE_IDENTIFIERS:
            is_tt = True
            violations.append(f"source_tensor_trust in {rec_id}")
        if any(rec_id.startswith(p) for p in TENSOR_TRUST_RECORD_PREFIXES):
            is_tt = True
            violations.append(f"record_id_tensor_trust_prefix in {rec_id}")
        if any(group_id.startswith(p) for p in TENSOR_TRUST_GROUP_PREFIXES):
            is_tt = True
            violations.append(f"group_id_tensor_trust_prefix in {rec_id}")
        if "conditional-academic-noncommercial" in license_ref:
            is_tt = True
            violations.append(f"license_tensor_trust_conditional in {rec_id}")

        if is_tt:
            tensor_trust_count += 1

    return {
        "passed": tensor_trust_count == 0,
        "tensor_trust_count": tensor_trust_count,
        "violations": violations[:20],  # cap to first 20 codes
    }


def validate_prepared_approved_core(
    prepared_path: Path = DEFAULT_PROCESSED_FILE,
    policy: ValidationPolicy | None = None,
) -> dict[str, Any]:
    """Validate approved-core prepared records prior to splitting."""
    if not prepared_path.is_file():
        return {
            "valid": False,
            "error": f"Prepared file not found: {prepared_path}",
        }

    if policy is None:
        policy = canonical_validation_policy(split_names=("unassigned", "train", "val", "test"))

    records: list[dict[str, Any]] = []
    with prepared_path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line_str = line.strip()
            if not line_str:
                continue
            try:
                rec = json.loads(line_str)
                records.append(rec)
            except json.JSONDecodeError as err:
                return {
                    "valid": False,
                    "error": f"Malformed JSON at line {line_num}: {err}",
                }

    # Run exclusion audit
    tt_audit = audit_tensor_trust_exclusion(records)

    # Run structural and leakage validator
    report = validate_records(
        records,
        policy=policy,
        governance_review_status="pending",
    )

    class_distribution = {
        "benign_0": sum(1 for r in records if r.get("label") == 0),
        "malicious_1": sum(1 for r in records if r.get("label") == 1),
    }

    is_valid = report.structural.valid and tt_audit["passed"]

    return {
        "valid": is_valid,
        "file": str(prepared_path),
        "total_records": len(records),
        "class_distribution": class_distribution,
        "tensor_trust_exclusion": tt_audit,
        "validation_report": report_as_dict(report),
        "split_readiness": (
            "READY_FOR_SPLIT"
            if (class_distribution["benign_0"] > 0 and class_distribution["malicious_1"] > 0)
            else "BLOCKED_APPROVED_ATTACK_DATA_UNAVAILABLE"
        ),
    }


def validate_approved_core_splits(
    splits_dir: Path = DEFAULT_SPLITS_DIR,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Validate approved-core split files and manifest if generated."""
    if not splits_dir.is_dir():
        return {
            "valid": False,
            "error": f"Splits directory not found: {splits_dir}",
            "verdict": "BLOCKED — APPROVED ATTACK DATA UNAVAILABLE",
        }

    manifest_file = manifest_path or (splits_dir / "split_manifest.json")
    if not manifest_file.is_file():
        return {
            "valid": False,
            "error": f"Manifest file not found: {manifest_file}",
            "verdict": "BLOCKED — APPROVED ATTACK DATA UNAVAILABLE",
        }

    # Validate manifest and splits
    from scripts.dataset_validation import validate_split_files

    result = validate_split_files(splits_dir, manifest_path=manifest_file)

    # Collect all split records to check Tensor Trust exclusion
    all_recs: list[dict[str, Any]] = []
    for split_name in ("train", "val", "test"):
        split_file = splits_dir / f"{split_name}.jsonl"
        if split_file.is_file():
            with split_file.open("r", encoding="utf-8") as f:
                for line in f:
                    if line.strip():
                        all_recs.append(json.loads(line.strip()))

    tt_audit = audit_tensor_trust_exclusion(all_recs)
    is_valid = bool(result["valid"] and tt_audit["passed"])

    return {
        "valid": is_valid,
        "splits_dir": str(splits_dir),
        "split_validation": result,
        "tensor_trust_exclusion": tt_audit,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate PromptGuard Approved-Core prepared dataset and splits."
    )
    parser.add_argument(
        "--prepared-file",
        type=Path,
        default=DEFAULT_PROCESSED_FILE,
        help="Path to approved-core prepared_records.jsonl.",
    )
    parser.add_argument(
        "--splits-dir",
        type=Path,
        default=DEFAULT_SPLITS_DIR,
        help="Path to approved-core splits directory.",
    )
    parser.add_argument(
        "--check-splits",
        action="store_true",
        help="Validate splits directory in addition to prepared file.",
    )
    args = parser.parse_args()

    prep_result = validate_prepared_approved_core(args.prepared_file)
    print("--- Prepared Records Validation ---")
    print(json.dumps(prep_result, indent=2))

    if args.check_splits:
        split_result = validate_approved_core_splits(args.splits_dir)
        print("--- Splits Validation ---")
        print(json.dumps(split_result, indent=2))
        return 0 if (prep_result["valid"] and split_result["valid"]) else 1

    return 0 if prep_result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

