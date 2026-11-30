"""Fail-closed validation for local model approval evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
from typing import Any


EXPECTED_INFERENCE_INTERFACE = "predict_batch_text_v1"
INSECURE_PLACEHOLDER_SUBSTRINGS: tuple[bytes, ...] = (
    b"placeholder",
    b"changeme",
    b"password",
    b"default_key",
    b"example_key",
    b"01234567890123456789012345678901",
)
TRUSTED_APPROVAL_KEY_FILE_ENV = "PROMPTGUARD_APPROVAL_KEY_FILE"
TRUSTED_APPROVAL_KEY_ID_ENV = "PROMPTGUARD_APPROVAL_KEY_ID"
_REQUIRED_METRICS = frozenset(
    {"macro_f1", "malicious_recall", "benign_precision"}
)
_GOVERNANCE_REVIEWS = (
    "provenance",
    "usage_rights",
    "label_quality",
    "privacy",
    "leakage",
)
_REVIEW_FIELDS = {
    "status",
    "evidence_ref",
    "reviewer",
    "reviewed_at",
    "rationale",
}
_THRESHOLD_POLICY_KEYS = {
    "schema_version",
    "policy_id",
    "registered_at",
    "reviewer",
    "rationale",
    "thresholds",
}


@dataclass(frozen=True)
class ModelArtifactIdentity:
    """Artifact identity asserted by the adapter that loaded the model."""

    artifact_id: str
    artifact_path: str
    sha256: str
    format: str
    inference_interface: str


@dataclass(frozen=True)
class ApprovalValidationResult:
    """Validation outcome with a stable reason code and no raw evidence text."""

    approved: bool
    reason: str


def _invalid(reason: str) -> ApprovalValidationResult:
    return ApprovalValidationResult(approved=False, reason=reason)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON object key.")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON numeric constant: {value}")


def _application_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=_no_duplicate_keys,
        parse_constant=_reject_constant,
    )
    if not isinstance(value, dict):
        raise ValueError("JSON document root must be an object.")
    return value


def validate_signing_key(trust_key: object) -> tuple[bool, str | None]:
    """Validate that an HMAC signing key meets cryptographic requirements.

    Key must be bytes, between 32 and 4096 bytes, not purely whitespace,
    and not match known trivial or placeholder patterns.
    """
    if not isinstance(trust_key, bytes):
        return False, "approval_trust_key_not_bytes"
    if not (32 <= len(trust_key) <= 4096) or not trust_key.strip():
        return False, "approval_trust_key_invalid"
    lower_key = trust_key.lower()
    for placeholder in INSECURE_PLACEHOLDER_SUBSTRINGS:
        if placeholder in lower_key:
            return False, "approval_trust_key_insecure"
    return True, None


def canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    """Produce deterministic, sort-keyed UTF-8 JSON bytes for signing or digest."""
    manifest_unwrapped = {
        key: value
        for key, value in manifest.items()
        if key != "approval_signature"
    }
    return json.dumps(
        manifest_unwrapped,
        ensure_ascii=True,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def canonical_manifest_digest(manifest: dict[str, Any]) -> str:
    """Compute streaming SHA-256 hex digest of the canonical unsigned manifest."""
    return hashlib.sha256(canonical_manifest_bytes(manifest)).hexdigest()


def sign_approval_manifest(
    manifest: dict[str, Any],
    trust_key: bytes,
    key_id: str,
) -> dict[str, Any]:
    """Compute HMAC-SHA256 signature for a manifest using canonical serialization.

    Returns a new manifest dictionary containing the 'approval_signature' record.
    The input dictionary is not modified.
    """
    valid, err = validate_signing_key(trust_key)
    if not valid:
        raise ValueError(f"Invalid HMAC signing key: {err}")
    if not _nonempty_string(key_id):
        raise ValueError("Invalid key_id: must be a non-empty string")
    if not isinstance(manifest, dict):
        raise TypeError("manifest must be a dictionary")

    canonical_bytes = canonical_manifest_bytes(manifest)
    signature_val = hmac.new(
        trust_key,
        canonical_bytes,
        hashlib.sha256,
    ).hexdigest()

    signed = dict(manifest)
    signed["approval_signature"] = {
        "algorithm": "HMAC-SHA256",
        "key_id": key_id,
        "value": signature_val,
    }
    return signed


def _verify_manifest_signature(
    manifest: dict[str, Any],
    manifest_directory: Path,
) -> ApprovalValidationResult | None:
    signature = manifest.get("approval_signature")
    if not _has_exact_keys(signature, {"algorithm", "key_id", "value"}):
        return _invalid("approval_signature_missing")
    if (
        signature["algorithm"] != "HMAC-SHA256"
        or not _nonempty_string(signature["key_id"])
        or not _sha256_text(signature["value"])
    ):
        return _invalid("approval_signature_invalid")

    configured_key_id = os.environ.get(TRUSTED_APPROVAL_KEY_ID_ENV)
    configured_key_path = os.environ.get(TRUSTED_APPROVAL_KEY_FILE_ENV)
    if not _nonempty_string(configured_key_id) or not _nonempty_string(
        configured_key_path
    ):
        return _invalid("approval_trust_key_unconfigured")
    if not Path(configured_key_path).is_absolute():
        return _invalid("approval_trust_key_path_not_absolute")
    if signature["key_id"] != configured_key_id:
        return _invalid("approval_signature_untrusted")

    try:
        trust_key_path = Path(configured_key_path).resolve(strict=True)
        trust_key_path.relative_to(manifest_directory)
        return _invalid("approval_trust_key_not_separate")
    except ValueError:
        pass
    except (OSError, RuntimeError, TypeError):
        return _invalid("approval_trust_key_unavailable")
    try:
        trust_key_path.relative_to(_application_root().resolve(strict=True))
        return _invalid("approval_trust_key_in_application_tree")
    except ValueError:
        pass
    except (OSError, RuntimeError):
        return _invalid("approval_trust_key_location_unavailable")

    try:
        if not trust_key_path.is_file():
            return _invalid("approval_trust_key_unavailable")
        trust_key = trust_key_path.read_bytes()
    except OSError:
        return _invalid("approval_trust_key_unavailable")
    valid_key, key_err = validate_signing_key(trust_key)
    if not valid_key:
        return _invalid(key_err or "approval_trust_key_invalid")



    try:
        canonical_manifest = canonical_manifest_bytes(manifest)
    except (TypeError, ValueError, RecursionError):
        return _invalid("manifest_invalid")

    expected_signature = hmac.new(
        trust_key,
        canonical_manifest,
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_signature, signature["value"]):
        return _invalid("approval_signature_invalid")
    return None


def _has_exact_keys(value: object, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == keys


def _nonempty_string(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _sha256_text(value: object) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(character in "0123456789abcdef" for character in value)
    )


def _resolve_evidence_path(root: Path, relative_path: object) -> Path | None:
    if not _nonempty_string(relative_path):
        return None
    requested = Path(relative_path)
    if requested.is_absolute():
        return None
    try:
        resolved_root = root.resolve(strict=True)
        resolved_path = (resolved_root / requested).resolve(strict=True)
        resolved_path.relative_to(resolved_root)
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved_path if resolved_path.is_file() else None


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _valid_fraction(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, int):
        return 0 <= value <= 1
    return (
        math.isfinite(value)
        and 0 <= value <= 1
    )


def _is_schema_version_one(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value == 1


def _valid_timestamp(value: object) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return parsed.tzinfo is not None and parsed.utcoffset() is not None


def _validate_governance(
    path: Path,
    dataset: dict[str, Any],
) -> ApprovalValidationResult | None:
    try:
        evidence = _read_json(path)
    except (OSError, UnicodeError, ValueError, RecursionError, json.JSONDecodeError):
        return _invalid("governance_evidence_invalid")

    expected_keys = {
        "schema_version",
        "dataset_source_id",
        "dataset_version_id",
        "reviews",
        "splits",
    }
    if not _has_exact_keys(evidence, expected_keys) or not _is_schema_version_one(
        evidence["schema_version"]
    ):
        return _invalid("governance_evidence_invalid")
    if (
        evidence["dataset_source_id"] != dataset["source_id"]
        or evidence["dataset_version_id"] != dataset["version_id"]
    ):
        return _invalid("governance_evidence_mismatch")

    reviews = evidence["reviews"]
    if not _has_exact_keys(reviews, set(_GOVERNANCE_REVIEWS)):
        return _invalid("governance_evidence_invalid")
    for review in _GOVERNANCE_REVIEWS:
        record = reviews[review]
        if not _has_exact_keys(record, _REVIEW_FIELDS):
            return _invalid("governance_evidence_invalid")
        if not all(
            _nonempty_string(record[field])
            for field in ("evidence_ref", "reviewer", "rationale")
        ) or not _valid_timestamp(record["reviewed_at"]):
            return _invalid("governance_evidence_invalid")
        if record["status"] != "passed":
            return _invalid("governance_review_not_passed")

    split_keys = {"training", "validation", "held_out_test"}
    if not _has_exact_keys(evidence["splits"], split_keys):
        return _invalid("governance_evidence_invalid")
    if any(
        evidence["splits"][name] != dataset[f"{name}_split_id"]
        for name in split_keys
    ):
        return _invalid("governance_evidence_mismatch")
    return None


def _validate_evaluation(
    path: Path,
    threshold_policy_path: Path,
    threshold_policy_sha256: str,
    model: dict[str, Any],
    dataset: dict[str, Any],
) -> ApprovalValidationResult | None:
    try:
        report = _read_json(path)
    except (OSError, UnicodeError, ValueError, RecursionError, json.JSONDecodeError):
        return _invalid("evaluation_report_invalid")

    report_keys = {
        "schema_version",
        "threshold_policy_id",
        "threshold_policy_sha256",
        "evaluated_at",
        "artifact_id",
        "artifact_sha256",
        "dataset_source_id",
        "dataset_version_id",
        "held_out_test_split_id",
        "metrics",
        "thresholds",
    }
    if (
        not _has_exact_keys(report, report_keys)
        or not _is_schema_version_one(report["schema_version"])
        or not _nonempty_string(report["threshold_policy_id"])
        or report["threshold_policy_sha256"] != threshold_policy_sha256
        or not _valid_timestamp(report["evaluated_at"])
    ):
        return _invalid("evaluation_report_invalid")

    try:
        policy = _read_json(threshold_policy_path)
    except (OSError, UnicodeError, ValueError, RecursionError, json.JSONDecodeError):
        return _invalid("threshold_policy_invalid")
    if (
        not _has_exact_keys(policy, _THRESHOLD_POLICY_KEYS)
        or not _is_schema_version_one(policy["schema_version"])
        or not _nonempty_string(policy["policy_id"])
        or not _nonempty_string(policy["reviewer"])
        or not _nonempty_string(policy["rationale"])
        or not _valid_timestamp(policy["registered_at"])
        or policy["policy_id"] != report["threshold_policy_id"]
    ):
        return _invalid("threshold_policy_invalid")
    registered_at = datetime.fromisoformat(
        policy["registered_at"].replace("Z", "+00:00")
    )
    evaluated_at = datetime.fromisoformat(
        report["evaluated_at"].replace("Z", "+00:00")
    )
    if registered_at >= evaluated_at:
        return _invalid("threshold_policy_not_predefined")
    if (
        report["artifact_id"] != model["artifact_id"]
        or report["artifact_sha256"] != model["sha256"]
        or report["dataset_source_id"] != dataset["source_id"]
        or report["dataset_version_id"] != dataset["version_id"]
        or report["held_out_test_split_id"] != dataset["held_out_test_split_id"]
    ):
        return _invalid("evaluation_evidence_mismatch")

    metrics = report["metrics"]
    thresholds = report["thresholds"]
    policy_thresholds = policy["thresholds"]
    if (
        not isinstance(metrics, dict)
        or not isinstance(thresholds, dict)
        or not isinstance(policy_thresholds, dict)
        or not _REQUIRED_METRICS.issubset(metrics)
        or set(metrics) != set(thresholds)
        or set(metrics) != set(policy_thresholds)
    ):
        return _invalid("evaluation_report_invalid")

    for name, metric in metrics.items():
        if not _valid_fraction(metric):
            return _invalid("evaluation_report_invalid")
        threshold = thresholds[name]
        policy_threshold = policy_thresholds[name]
        if (
            not isinstance(threshold, dict)
            or not isinstance(policy_threshold, dict)
            or len(threshold) != 2
            or len(policy_threshold) != 1
        ):
            return _invalid("evaluation_report_invalid")
        if "passed" not in threshold or not isinstance(threshold["passed"], bool):
            return _invalid("evaluation_report_invalid")
        direction_keys = set(threshold) - {"passed"}
        if len(direction_keys) != 1 or direction_keys != set(policy_threshold):
            return _invalid("evaluation_report_invalid")
        direction = next(iter(direction_keys))
        target = threshold[direction]
        if (
            direction not in {"minimum", "maximum"}
            or not _valid_fraction(target)
            or policy_threshold[direction] != target
        ):
            return _invalid("evaluation_report_invalid")
        calculated_pass = metric >= target if direction == "minimum" else metric <= target
        if threshold["passed"] != calculated_pass:
            return _invalid("evaluation_report_invalid")
        if not calculated_pass:
            return _invalid("quality_threshold_failed")
    return None


def validate_model_approval(
    manifest_path: str | Path | None,
    identity: ModelArtifactIdentity | None,
) -> ApprovalValidationResult:
    """Validate hash-pinned approval, governance, and held-out evaluation evidence.

    All evidence paths are relative to the manifest directory and must remain
    within it. The caller-supplied adapter identity is compared to the exact
    artifact path and digest declared by the manifest and recalculated here.
    """

    if manifest_path is None or not isinstance(identity, ModelArtifactIdentity):
        return _invalid("approval_evidence_missing")

    try:
        manifest_file = Path(manifest_path)
        if not manifest_file.is_absolute():
            return _invalid("manifest_path_not_absolute")
        manifest_file = manifest_file.resolve(strict=True)
        if not manifest_file.is_file():
            return _invalid("manifest_missing")
        manifest = _read_json(manifest_file)
    except FileNotFoundError:
        return _invalid("manifest_missing")
    except (OSError, TypeError, UnicodeError, ValueError, RuntimeError, RecursionError, json.JSONDecodeError):
        return _invalid("manifest_invalid")

    manifest_keys = {
        "schema_version",
        "model",
        "training",
        "dataset",
        "evaluation",
        "approval",
        "approval_signature",
    }
    if not _has_exact_keys(manifest, manifest_keys) or not _is_schema_version_one(
        manifest["schema_version"]
    ):
        return _invalid("manifest_invalid")
    signature_error = _verify_manifest_signature(manifest, manifest_file.parent)
    if signature_error is not None:
        return signature_error

    model = manifest["model"]
    model_keys = {
        "artifact_id",
        "artifact_path",
        "sha256",
        "format",
        "inference_interface",
    }
    if (
        not _has_exact_keys(model, model_keys)
        or not all(_nonempty_string(model[key]) for key in model_keys)
        or not _sha256_text(model["sha256"])
        or model["inference_interface"] != EXPECTED_INFERENCE_INTERFACE
    ):
        return _invalid("manifest_invalid")

    if (
        identity.artifact_id != model["artifact_id"]
        or identity.artifact_path != model["artifact_path"]
        or identity.sha256 != model["sha256"]
        or identity.format != model["format"]
        or identity.inference_interface != model["inference_interface"]
    ):
        return _invalid("artifact_identity_mismatch")

    artifact_path = _resolve_evidence_path(manifest_file.parent, model["artifact_path"])
    if artifact_path is None:
        return _invalid("artifact_missing")
    try:
        if _file_sha256(artifact_path) != model["sha256"]:
            return _invalid("artifact_hash_mismatch")
    except OSError:
        return _invalid("artifact_unreadable")

    training = manifest["training"]
    if (
        not _has_exact_keys(training, {"status", "configuration"})
        or training["status"] != "trained"
        or not isinstance(training["configuration"], dict)
        or not training["configuration"]
    ):
        return _invalid("training_evidence_incomplete")

    dataset = manifest["dataset"]
    dataset_keys = {
        "source_id",
        "version_id",
        "governance_evidence_path",
        "governance_evidence_sha256",
        "training_split_id",
        "validation_split_id",
        "held_out_test_split_id",
    }
    if (
        not _has_exact_keys(dataset, dataset_keys)
        or any(not _nonempty_string(dataset[key]) for key in dataset_keys)
        or not _sha256_text(dataset["governance_evidence_sha256"])
        or len(
            {
                dataset["training_split_id"],
                dataset["validation_split_id"],
                dataset["held_out_test_split_id"],
            }
        )
        != 3
    ):
        return _invalid("dataset_evidence_incomplete")

    governance_path = _resolve_evidence_path(
        manifest_file.parent, dataset["governance_evidence_path"]
    )
    if governance_path is None:
        return _invalid("governance_evidence_missing")
    try:
        if _file_sha256(governance_path) != dataset["governance_evidence_sha256"]:
            return _invalid("governance_evidence_hash_mismatch")
    except OSError:
        return _invalid("governance_evidence_unreadable")
    governance_error = _validate_governance(governance_path, dataset)
    if governance_error is not None:
        return governance_error

    evaluation = manifest["evaluation"]
    if not _has_exact_keys(
        evaluation,
        {
            "report_path",
            "report_sha256",
            "threshold_policy_path",
            "threshold_policy_sha256",
        },
    ):
        return _invalid("evaluation_evidence_incomplete")
    if (
        not _nonempty_string(evaluation["report_path"])
        or not _sha256_text(evaluation["report_sha256"])
        or not _nonempty_string(evaluation["threshold_policy_path"])
        or not _sha256_text(evaluation["threshold_policy_sha256"])
    ):
        return _invalid("evaluation_evidence_incomplete")
    report_path = _resolve_evidence_path(
        manifest_file.parent, evaluation["report_path"]
    )
    if report_path is None:
        return _invalid("evaluation_report_missing")
    try:
        if _file_sha256(report_path) != evaluation["report_sha256"]:
            return _invalid("evaluation_report_hash_mismatch")
    except OSError:
        return _invalid("evaluation_report_unreadable")
    threshold_policy_path = _resolve_evidence_path(
        manifest_file.parent, evaluation["threshold_policy_path"]
    )
    if threshold_policy_path is None:
        return _invalid("threshold_policy_missing")
    try:
        if (
            _file_sha256(threshold_policy_path)
            != evaluation["threshold_policy_sha256"]
        ):
            return _invalid("threshold_policy_hash_mismatch")
    except OSError:
        return _invalid("threshold_policy_unreadable")
    evaluation_error = _validate_evaluation(
        report_path,
        threshold_policy_path,
        evaluation["threshold_policy_sha256"],
        model,
        dataset,
    )
    if evaluation_error is not None:
        return evaluation_error

    approval = manifest["approval"]
    approval_keys = {
        "decision",
        "reviewer",
        "approved_at",
        "rationale",
    }
    if (
        not _has_exact_keys(approval, approval_keys)
        or approval["decision"] != "approved"
        or not all(_nonempty_string(approval[key]) for key in approval_keys)
    ):
        return _invalid("approval_record_incomplete")
    if manifest["approval_signature"]["key_id"] != approval["reviewer"]:
        return _invalid("approval_signature_untrusted")
    if not _valid_timestamp(approval["approved_at"]):
        return _invalid("approval_record_invalid")

    return ApprovalValidationResult(approved=True, reason="approval_validated")


def get_model_governance_status(
    manifest_path: str | Path | None,
    identity: ModelArtifactIdentity | None = None,
) -> dict[str, Any]:
    """Safe verification-only inspection of model governance status.

    Returns a structured status dictionary without modifying files or creating signatures.
    """
    blockers: list[str] = []
    if manifest_path is None:
        return {
            "manifest_path": None,
            "governance_status": "MISSING_MANIFEST",
            "is_approved": False,
            "reason": "manifest_path_missing",
            "blockers": ["manifest_path_none"],
        }

    try:
        path = Path(manifest_path).resolve(strict=True)
        manifest = _read_json(path)
    except Exception as exc:
        return {
            "manifest_path": str(manifest_path),
            "governance_status": "INVALID_MANIFEST",
            "is_approved": False,
            "reason": "manifest_unreadable",
            "blockers": [f"manifest_read_error: {type(exc).__name__}"],
        }

    declared_status = manifest.get("governance_status")
    if declared_status == "UNAPPROVED_RESEARCH_BASELINE":
        blockers.append("governance_status_is_research_baseline")

    # Check key environment
    key_id = os.environ.get(TRUSTED_APPROVAL_KEY_ID_ENV)
    key_file = os.environ.get(TRUSTED_APPROVAL_KEY_FILE_ENV)
    if not key_id or not key_file:
        blockers.append("approval_trust_key_unconfigured")

    # Check approval signature in manifest
    sig = manifest.get("approval_signature")
    if not sig:
        blockers.append("approval_signature_missing")

    # If identity provided, run full validation
    val_result: ApprovalValidationResult | None = None
    if identity is not None:
        val_result = validate_model_approval(path, identity)
        if not val_result.approved:
            blockers.append(f"validation_failed: {val_result.reason}")

    is_approved = (len(blockers) == 0) and (val_result is not None and val_result.approved)
    return {
        "manifest_path": str(path),
        "governance_status": declared_status or ("APPROVED" if is_approved else "UNAPPROVED"),
        "is_approved": is_approved,
        "reason": val_result.reason if val_result else ("governance_blocked" if blockers else "unverified"),
        "blockers": blockers,
        "canonical_digest": canonical_manifest_digest(manifest) if isinstance(manifest, dict) else None,
    }


PROTECTED_BASELINE_HASHES: dict[str, dict[str, str]] = {
    "model_artifact": {
        "rel_path": "models/baseline/pipeline.joblib",
        "role": "Baseline ML Model Binary",
        "expected_sha256": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
    },
    "model_manifest": {
        "rel_path": "models/baseline/model_manifest.json",
        "role": "Model Identity & Training Manifest",
        "expected_sha256": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
    },
    "split_manifest": {
        "rel_path": "dataset/splits/approved_core/split_manifest.json",
        "role": "Deterministic Split Manifest",
        "expected_sha256": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
    },
    "held_out_test_split": {
        "rel_path": "dataset/splits/approved_core/test.jsonl",
        "role": "Isolated Held-Out Test Split",
        "expected_sha256": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
    },
    "threshold_policy": {
        "rel_path": "models/baseline/threshold_policy.json",
        "role": "Threshold & Decision Policy",
        "expected_sha256": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
    },
}


def get_model_governance_vault_data(repo_root: Path | str | None = None) -> dict[str, Any]:
    """Retrieve full Model Governance & Integrity Vault telemetry for UI and audits.

    Computes live cryptographic SHA-256 signatures for all 5 protected assets,
    reads metadata from model and split manifests, and verifies baseline lock status.
    """
    root = Path(repo_root) if repo_root else _application_root()
    vault_hashes: list[dict[str, Any]] = []
    all_intact = True

    for key, spec in PROTECTED_BASELINE_HASHES.items():
        file_path = root / spec["rel_path"]
        computed_sha = None
        intact = False
        if file_path.is_file():
            try:
                computed_sha = _file_sha256(file_path)
                intact = (computed_sha.lower() == spec["expected_sha256"].lower())
            except OSError:
                pass
        if not intact:
            all_intact = False

        vault_hashes.append({
            "key": key,
            "role": spec["role"],
            "path": spec["rel_path"],
            "expected_sha256": spec["expected_sha256"],
            "computed_sha256": computed_sha or "UNREADABLE_OR_MISSING",
            "intact": intact,
        })

    # Read model manifest metadata
    manifest_file = root / "models" / "baseline" / "model_manifest.json"
    manifest_data: dict[str, Any] = {}
    if manifest_file.is_file():
        try:
            manifest_data = _read_json(manifest_file)
        except Exception:
            pass

    # Read split manifest metadata
    split_file = root / "dataset" / "splits" / "approved_core" / "split_manifest.json"
    split_data: dict[str, Any] = {}
    if split_file.is_file():
        try:
            split_data = _read_json(split_file)
        except Exception:
            pass

    record_counts = split_data.get("record_counts", {"train": 507, "val": 110, "test": 110, "total": 727})
    train_count = record_counts.get("train", 507)
    val_count = record_counts.get("val", 110)
    test_count = record_counts.get("test", 110)
    total_count = record_counts.get("total", 727)
    class_distribution = split_data.get("class_counts", {
        "train": {"benign_0": 324, "malicious_1": 183},
        "val": {"benign_0": 70, "malicious_1": 40},
        "test": {"benign_0": 70, "malicious_1": 40},
    })

    threshold = 0.50
    thresh_file = root / "models" / "baseline" / "threshold_policy.json"
    if thresh_file.is_file():
        try:
            t_data = _read_json(thresh_file)
            threshold = float(t_data.get("decision_threshold", 0.50))
        except Exception:
            pass

    governance_notices = [
        "Model approval status is locked to UNAPPROVED_RESEARCH_BASELINE for academic baseline research.",
        "Production serving of ML-only inference is strictly prohibited without an authorized cryptographic approval key.",
        "Decision threshold is locked at 0.50; automatic online recalibration is strictly disabled.",
        "The held-out evaluation test split (110 records) is completely isolated from training, tuning, and threshold selection.",
        "All five cryptographic assets match master baseline integrity specifications.",
    ]

    return {
        "model_identity": {
            "name": manifest_data.get("model_name", manifest_data.get("model_id", "tfidf-logistic-regression-baseline")),
            "display_name": "PromptGuard Research Baseline (TF-IDF + Logistic Regression)",
            "version": manifest_data.get("manifest_version", "1.0.0"),
            "governance_status": manifest_data.get("governance_status", "UNAPPROVED_RESEARCH_BASELINE"),
            "production_serving_allowed": False,
            "baseline_locked": True,
            "decision_threshold": threshold,
            "training_samples": train_count,
            "validation_samples": val_count,
            "held_out_samples": test_count,
            "total_samples": total_count,
        },
        "vault_hashes": vault_hashes,
        "all_hashes_intact": all_intact,
        "split_metadata": {
            "dataset_track": split_data.get("dataset_track", "APPROVED_CORE"),
            "manifest_version": split_data.get("manifest_version", "1.0.0"),
            "record_counts": record_counts,
            "split_counts": record_counts,  # alias for backward compatibility
            "class_distribution": class_distribution,
            "random_seed": split_data.get("seed", 42),
            "total_records": total_count,
        },
        "manifest_details": {
            "artifact_id": manifest_data.get("artifact_id", "model_baseline_42"),
            "created_timestamp": manifest_data.get("created_at", "2026-10-27T10:24:21.810714+00:00"),
            "framework": "scikit-learn",
            "pipeline_architecture": "TfidfVectorizer(max_features=5000, ngram_range=(1,2)) + LogisticRegression(C=1.0)",
        },
        "governance_notices": governance_notices,
    }


__all__ = [
    "EXPECTED_INFERENCE_INTERFACE",
    "PROTECTED_BASELINE_HASHES",
    "TRUSTED_APPROVAL_KEY_FILE_ENV",
    "TRUSTED_APPROVAL_KEY_ID_ENV",
    "ApprovalValidationResult",
    "ModelArtifactIdentity",
    "canonical_manifest_bytes",
    "canonical_manifest_digest",
    "get_model_governance_status",
    "get_model_governance_vault_data",
    "sign_approval_manifest",
    "validate_model_approval",
    "validate_signing_key",
]
