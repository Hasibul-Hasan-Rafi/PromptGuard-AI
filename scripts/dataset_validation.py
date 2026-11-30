"""In-memory dataset structure and leakage checks; this module performs no I/O."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Mapping


_SAFE_RECORD_ID = re.compile(r"[A-Za-z0-9._:-]{1,128}\Z")
_GOVERNANCE_REVIEW_STATES = frozenset(
    {"not_reviewed", "pending", "human_review_required"}
)


@dataclass(frozen=True)
class ValidationPolicy:
    """Caller-supplied schema and split vocabulary; no policy is inferred."""

    required_fields: tuple[str, ...]
    record_id_field: str
    text_field: str
    source_label_field: str
    source_label_mapping: Mapping[str, str]
    allowed_labels: frozenset[str]
    binary_labels: frozenset[str]
    group_id_field: str
    split_field: str
    split_names: tuple[str, ...]
    context_fields: tuple[str, ...]


@dataclass(frozen=True)
class ValidationIssue:
    code: str
    record_refs: tuple[str, ...]


@dataclass(frozen=True)
class StructuralValidation:
    valid: bool
    counts: dict[str, int]
    issues: tuple[ValidationIssue, ...]


@dataclass(frozen=True)
class LeakageValidation:
    valid: bool
    counts: dict[str, int]
    issues: tuple[ValidationIssue, ...]


@dataclass(frozen=True)
class DatasetValidationReport:
    structural: StructuralValidation
    leakage: LeakageValidation
    governance_review_status: str


def _policy_issues(policy: object) -> list[str]:
    if not isinstance(policy, ValidationPolicy):
        return ["invalid_policy_type"]

    if (
        not isinstance(policy.required_fields, tuple)
        or not isinstance(policy.context_fields, tuple)
        or not isinstance(policy.split_names, tuple)
        or not isinstance(policy.allowed_labels, frozenset)
        or not isinstance(policy.binary_labels, frozenset)
        or not isinstance(policy.source_label_mapping, Mapping)
    ):
        return ["invalid_policy_container_type"]

    issues: list[str] = []
    core_fields = (
        policy.record_id_field,
        policy.text_field,
        policy.source_label_field,
        policy.group_id_field,
        policy.split_field,
    )
    field_names = (*policy.required_fields, *core_fields, *policy.context_fields)
    if not all(isinstance(name, str) and name for name in field_names):
        issues.append("invalid_policy_field_name")
        return issues
    if len(set(core_fields)) != len(core_fields):
        issues.append("core_field_collision")
    if len(set(policy.context_fields)) != len(policy.context_fields) or set(
        policy.context_fields
    ).intersection(core_fields):
        issues.append("context_field_collision")
    if len(set(policy.required_fields)) != len(policy.required_fields):
        issues.append("duplicate_required_field")
    if not set((*core_fields, *policy.context_fields)).issubset(
        policy.required_fields
    ):
        issues.append("required_fields_incomplete")

    if not all(
        isinstance(label, str) and label for label in policy.allowed_labels
    ) or not all(
        isinstance(label, str) and label for label in policy.binary_labels
    ):
        issues.append("invalid_label_vocabulary")
        return issues
    if (
        len(policy.binary_labels) != 2
        or not policy.binary_labels.issubset(policy.allowed_labels)
    ):
        issues.append("invalid_binary_label_vocabulary")
    if not policy.allowed_labels:
        issues.append("empty_label_vocabulary")
    if not policy.source_label_mapping:
        issues.append("empty_source_label_mapping")
    elif any(
        not isinstance(source, str)
        or not source
        or not isinstance(target, str)
        or not target
        or target not in policy.allowed_labels
        for source, target in policy.source_label_mapping.items()
    ):
        issues.append("invalid_source_label_mapping")
    non_binary_labels = policy.allowed_labels - policy.binary_labels
    if any(
        source in non_binary_labels and target in policy.binary_labels
        for source, target in policy.source_label_mapping.items()
    ):
        issues.append("non_binary_label_mapped_to_binary")
    if not all(isinstance(name, str) and name for name in policy.split_names):
        issues.append("invalid_split_vocabulary")
    elif len(policy.split_names) < 2 or len(set(policy.split_names)) != len(
        policy.split_names
    ):
        issues.append("invalid_split_vocabulary")
    return issues


def _opaque_record_ref(record: object, policy: ValidationPolicy, index: int) -> str:
    if isinstance(record, dict):
        identifier = record.get(policy.record_id_field)
        if isinstance(identifier, str) and _SAFE_RECORD_ID.fullmatch(identifier):
            return hashlib.sha256(identifier.encode("utf-8")).hexdigest()[:16]
    return f"row-{index + 1:06d}"


def _issue(code: str, *record_refs: str) -> ValidationIssue:
    return ValidationIssue(code=code, record_refs=tuple(sorted(set(record_refs))))


def validate_records(
    records: Iterable[object],
    *,
    policy: ValidationPolicy,
    governance_review_status: str,
) -> DatasetValidationReport:
    """Validate caller-provided records without opening, discovering, or writing files.

    Governance status is deliberately limited to non-approved states. This
    structural validator cannot establish or grant dataset approval.
    """

    if (
        not isinstance(governance_review_status, str)
        or governance_review_status not in _GOVERNANCE_REVIEW_STATES
    ):
        raise ValueError("Unsupported governance review status.")
    if isinstance(records, (str, bytes, Mapping)):
        raise TypeError("records must be an iterable of record objects.")
    try:
        record_iterator = iter(records)
    except TypeError as error:
        raise TypeError("records must be an iterable of record objects.") from error

    materialized_records = list(record_iterator)
    policy_errors = _policy_issues(policy)
    structural_issues: list[ValidationIssue] = [_issue(code) for code in policy_errors]
    leakage_issues: list[ValidationIssue] = []

    structural_counts = {
        "records": len(materialized_records),
        "valid_records": 0,
        "missing_required_fields": 0,
        "invalid_labels": 0,
        "missing_context_records": 0,
        "empty_text_records": 0,
        "duplicate_record_ids": 0,
    }
    leakage_counts = {
        "exact_duplicate_groups": 0,
        "exact_duplicate_records": 0,
        "exact_duplicate_cross_split_groups": 0,
        "groups_crossing_splits": 0,
        "records_missing_group_for_leakage": 0,
        "records_missing_split_for_leakage": 0,
        "records_unassessable": 0,
    }

    if policy_errors:
        leakage_issues.append(_issue("invalid_policy"))
        return DatasetValidationReport(
            structural=StructuralValidation(
                valid=False,
                counts=structural_counts,
                issues=tuple(structural_issues),
            ),
            leakage=LeakageValidation(
                valid=False,
                counts=leakage_counts,
                issues=tuple(leakage_issues),
            ),
            governance_review_status=governance_review_status,
        )

    refs = [
        _opaque_record_ref(record, policy, index)
        for index, record in enumerate(materialized_records)
    ]
    if not materialized_records:
        structural_issues.append(_issue("empty_input"))

    exact_text_rows: dict[str, list[int]] = {}
    group_splits: dict[str, dict[str, list[int]]] = {}
    row_splits: dict[int, str] = {}
    record_id_rows: dict[str, list[int]] = {}
    records_without_group: set[int] = set()
    records_without_split: set[int] = set()
    unassessable_records: set[int] = set()
    valid_record_indices: set[int] = set()

    for index, record in enumerate(materialized_records):
        record_ref = refs[index]
        if not isinstance(record, dict):
            structural_issues.append(_issue("record_not_object", record_ref))
            unassessable_records.add(index)
            continue

        row_valid = True
        missing_fields = [
            name for name in policy.required_fields if name not in record
        ]
        if missing_fields:
            structural_counts["missing_required_fields"] += 1
            structural_issues.append(_issue("required_field_missing", record_ref))
            row_valid = False

        missing_context = [
            name
            for name in policy.context_fields
            if name not in record
            or record[name] is None
            or record[name] == ""
            or record[name] == "unknown"
        ]
        if missing_context:
            structural_counts["missing_context_records"] += 1
            structural_issues.append(_issue("context_metadata_missing", record_ref))
            row_valid = False

        source_label = record.get(policy.source_label_field)
        if not isinstance(source_label, str):
            structural_counts["invalid_labels"] += 1
            structural_issues.append(_issue("source_label_missing_or_invalid", record_ref))
            row_valid = False
        elif source_label not in policy.source_label_mapping:
            structural_counts["invalid_labels"] += 1
            structural_issues.append(
                _issue("unsupported_source_label_mapping", record_ref)
            )
            row_valid = False
        else:
            mapped_label = policy.source_label_mapping[source_label]
            if mapped_label not in policy.allowed_labels:
                structural_counts["invalid_labels"] += 1
                structural_issues.append(_issue("mapped_label_not_allowed", record_ref))
                row_valid = False
            elif (
                source_label in policy.allowed_labels - policy.binary_labels
                and mapped_label in policy.binary_labels
            ):
                structural_counts["invalid_labels"] += 1
                structural_issues.append(
                    _issue("non_binary_label_mapped_to_binary", record_ref)
                )
                row_valid = False

        record_id = record.get(policy.record_id_field)
        if not isinstance(record_id, str) or not _SAFE_RECORD_ID.fullmatch(record_id):
            structural_issues.append(_issue("opaque_record_id_invalid", record_ref))
            row_valid = False
        if isinstance(record_id, str) and record_id:
            record_id_rows.setdefault(record_id, []).append(index)

        text = record.get(policy.text_field)
        if isinstance(text, str):
            if text.strip():
                exact_text_rows.setdefault(text, []).append(index)
            else:
                structural_counts["empty_text_records"] += 1
                structural_issues.append(_issue("text_field_empty", record_ref))
                row_valid = False
        else:
            structural_issues.append(_issue("text_field_invalid", record_ref))
            row_valid = False

        group_id = record.get(policy.group_id_field)
        if not isinstance(group_id, str) or not group_id.strip():
            structural_issues.append(_issue("group_id_invalid", record_ref))
            row_valid = False
            records_without_group.add(index)

        split_name = record.get(policy.split_field)
        if (
            not isinstance(split_name, str)
            or split_name not in policy.split_names
        ):
            structural_issues.append(_issue("split_assignment_invalid", record_ref))
            row_valid = False
            records_without_split.add(index)
        else:
            row_splits[index] = split_name

        if (
            isinstance(group_id, str)
            and group_id.strip()
            and isinstance(split_name, str)
            and split_name in policy.split_names
        ):
            group_splits.setdefault(group_id, {}).setdefault(split_name, []).append(
                index
            )

        if row_valid:
            valid_record_indices.add(index)

    for duplicate_indices in record_id_rows.values():
        if len(duplicate_indices) > 1:
            structural_counts["duplicate_record_ids"] += len(duplicate_indices) - 1
            duplicate_index_set = set(duplicate_indices)
            valid_record_indices.difference_update(duplicate_index_set)
            issue_refs = tuple(
                f"row-{index + 1:06d}" for index in duplicate_indices
            )
            structural_issues.append(_issue("duplicate_record_id", *issue_refs))
    structural_counts["valid_records"] = len(valid_record_indices)

    if records_without_group:
        leakage_counts["records_missing_group_for_leakage"] = len(records_without_group)
        leakage_issues.extend(
            _issue("group_assignment_unavailable", refs[index])
            for index in sorted(records_without_group)
        )
    if records_without_split:
        leakage_counts["records_missing_split_for_leakage"] = len(records_without_split)
        leakage_issues.extend(
            _issue("split_assignment_unavailable", refs[index])
            for index in sorted(records_without_split)
        )
    if unassessable_records:
        leakage_counts["records_unassessable"] = len(unassessable_records)
        leakage_issues.extend(
            _issue("record_unassessable", refs[index])
            for index in sorted(unassessable_records)
        )

    exact_duplicate_groups = 0
    exact_duplicate_records = 0
    exact_cross_split_groups = 0
    for duplicate_rows in exact_text_rows.values():
        if len(duplicate_rows) < 2:
            continue
        exact_duplicate_groups += 1
        exact_duplicate_records += len(duplicate_rows) - 1
        duplicate_refs = tuple(refs[index] for index in duplicate_rows)
        leakage_issues.append(_issue("exact_duplicate_detected", *duplicate_refs))
        duplicate_splits = {row_splits[index] for index in duplicate_rows if index in row_splits}
        if len(duplicate_splits) > 1:
            exact_cross_split_groups += 1
            leakage_issues.append(
                _issue("exact_duplicate_cross_split", *duplicate_refs)
            )

    cross_split_groups = 0
    for split_rows in group_splits.values():
        if len(split_rows) <= 1:
            continue
        cross_split_groups += 1
        group_refs = tuple(
            refs[index]
            for row_indices in split_rows.values()
            for index in row_indices
        )
        leakage_issues.append(_issue("group_cross_split", *group_refs))

    leakage_counts.update(
        {
            "exact_duplicate_groups": exact_duplicate_groups,
            "exact_duplicate_records": exact_duplicate_records,
            "exact_duplicate_cross_split_groups": exact_cross_split_groups,
            "groups_crossing_splits": cross_split_groups,
        }
    )
    has_cross_split_leakage = bool(
        exact_cross_split_groups
        or cross_split_groups
        or records_without_group
        or records_without_split
        or unassessable_records
    )

    return DatasetValidationReport(
        structural=StructuralValidation(
            valid=not structural_issues,
            counts=structural_counts,
            issues=tuple(structural_issues),
        ),
        leakage=LeakageValidation(
            valid=not has_cross_split_leakage,
            counts=leakage_counts,
            issues=tuple(leakage_issues),
        ),
        governance_review_status=governance_review_status,
    )


def assign_groups_for_test_only(
    group_ids: Iterable[str],
    *,
    split_names: tuple[str, ...],
    seed: str,
) -> dict[str, str]:
    """Assign synthetic groups deterministically for tests, not production splits."""

    if not isinstance(seed, str) or not seed:
        raise ValueError("An explicit non-empty test seed is required.")
    if (
        not isinstance(split_names, tuple)
        or len(split_names) < 2
        or len(set(split_names)) != len(split_names)
        or not all(isinstance(name, str) and name for name in split_names)
    ):
        raise ValueError("An explicit split configuration is required.")

    unique_group_ids = set(group_ids)
    if not all(isinstance(group_id, str) and group_id for group_id in unique_group_ids):
        raise ValueError("Group IDs must be non-empty strings.")

    result: dict[str, str] = {}
    for group_id in sorted(unique_group_ids):
        digest = hashlib.sha256(f"{seed}\0{group_id}".encode("utf-8")).digest()
        split_index = int.from_bytes(digest[:8], "big") % len(split_names)
        result[group_id] = split_names[split_index]
    return result


def report_as_dict(report: DatasetValidationReport) -> dict[str, object]:
    """Return a payload-free report containing codes, opaque refs, and counts."""

    return asdict(report)


def canonical_validation_policy(
    split_names: tuple[str, ...] = ("train", "val", "test"),
) -> ValidationPolicy:
    """Return standard schema policy for PromptGuard canonical records."""
    return ValidationPolicy(
        required_fields=(
            "record_id",
            "text",
            "source_label",
            "group_id",
            "split",
            "source_channel",
            "trust_role",
            "presentation_role",
            "context_reference",
            "authorization_context",
        ),
        record_id_field="record_id",
        text_field="text",
        source_label_field="source_label",
        source_label_mapping={
            "benign": "absent",
            "malicious": "present",
            "fixture-positive": "present",
            "fixture-negative": "absent",
        },
        allowed_labels=frozenset(
            {"present", "absent", "unknown", "out_of_scope", "ambiguous"}
        ),
        binary_labels=frozenset({"present", "absent"}),
        group_id_field="group_id",
        split_field="split",
        split_names=tuple(split_names),
        context_fields=(
            "source_channel",
            "trust_role",
            "presentation_role",
            "context_reference",
            "authorization_context",
        ),
    )


def validate_split_files(
    splits_dir: Path,
    *,
    manifest_path: Path | None = None,
    policy: ValidationPolicy | None = None,
    governance_review_status: str = "pending",
) -> dict[str, Any]:
    """Validate on-disk dataset splits, manifest hashes, and cross-split leakage."""
    if not splits_dir.is_dir():
        raise FileNotFoundError(f"Splits directory not found: {splits_dir}")

    if policy is None:
        policy = canonical_validation_policy()

    manifest_check: dict[str, Any] = {"status": "skipped", "issues": []}
    if manifest_path is None:
        default_manifest = splits_dir / "split_manifest.json"
        if default_manifest.is_file():
            manifest_path = default_manifest

    if manifest_path is not None and manifest_path.is_file():
        try:
            with manifest_path.open("r", encoding="utf-8") as f:
                manifest_data = json.load(f)
            manifest_files = manifest_data.get("files", {})
            hash_issues = []
            for split_name, file_info in manifest_files.items():
                file_rel = file_info.get("path", f"{split_name}.jsonl")
                file_full = splits_dir / file_rel
                if not file_full.is_file():
                    hash_issues.append(f"missing_file_{split_name}")
                    continue
                expected_sha = file_info.get("sha256")
                actual_sha = hashlib.sha256(file_full.read_bytes()).hexdigest()
                if expected_sha and actual_sha != expected_sha:
                    hash_issues.append(f"sha256_mismatch_{split_name}")
            manifest_check = {
                "status": "passed" if not hash_issues else "failed",
                "issues": hash_issues,
                "manifest_file": str(manifest_path),
            }
        except (json.JSONDecodeError, OSError) as err:
            manifest_check = {"status": "error", "issues": [str(err)]}

    records: list[dict[str, Any]] = []
    split_record_counts: dict[str, int] = {}
    split_class_counts: dict[str, dict[str, int]] = {}

    for split_name in policy.split_names:
        file_path = splits_dir / f"{split_name}.jsonl"
        if not file_path.is_file():
            raise FileNotFoundError(f"Required split file missing: {file_path}")

        split_record_counts[split_name] = 0
        split_class_counts[split_name] = {"absent": 0, "present": 0}

        with file_path.open("r", encoding="utf-8") as f:
            for line in f:
                line_str = line.strip()
                if not line_str:
                    continue
                rec = json.loads(line_str)
                records.append(rec)
                split_record_counts[split_name] += 1
                mapped_label = policy.source_label_mapping.get(
                    rec.get(policy.source_label_field, ""), "unknown"
                )
                if mapped_label in split_class_counts[split_name]:
                    split_class_counts[split_name][mapped_label] += 1

    report = validate_records(
        records,
        policy=policy,
        governance_review_status=governance_review_status,
    )

    report_dict = report_as_dict(report)
    is_valid = (
        report.structural.valid
        and report.leakage.valid
        and manifest_check.get("status") in ("passed", "skipped")
    )

    return {
        "valid": is_valid,
        "manifest_check": manifest_check,
        "split_counts": split_record_counts,
        "split_class_counts": split_class_counts,
        "total_records": len(records),
        "validation_report": report_dict,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Validate PromptGuard dataset splits for schema and leakage."
    )
    parser.add_argument(
        "--splits-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "dataset" / "splits",
        help="Path to directory containing train.jsonl, val.jsonl, and test.jsonl.",
    )
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional path to split_manifest.json to verify digests.",
    )
    args = parser.parse_args()

    result = validate_split_files(args.splits_dir, manifest_path=args.manifest)
    print(json.dumps(result, indent=2))
    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

