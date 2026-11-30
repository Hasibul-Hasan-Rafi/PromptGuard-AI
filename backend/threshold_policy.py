"""Validation-only decision threshold calibration and policy management.

Phase 26 implementation for PromptGuard-AI:
- Evaluates candidate decision thresholds exclusively against validation data (val.jsonl).
- Strictly rejects held-out test data (test.jsonl) by filename and SHA-256 check.
- Never invokes .fit() or .fit_transform().
- Computes comprehensive operating metrics across candidate thresholds.
- Binds provenance: model hash, validation split hash, grid parameters, and timestamps.
- Preserves the fixed historical baseline (0.50) unless an authorized policy change occurs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Sequence

KNOWN_TEST_SPLIT_SHA256 = "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb"
DEFAULT_CANDIDATE_GRID = (
    0.05, 0.10, 0.15, 0.20, 0.25, 0.30, 0.35, 0.40, 0.45,
    0.50, 0.55, 0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95,
)


def _file_sha256(path: Path) -> str:
    """Compute streaming SHA-256 digest of a file in 64 KB chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def compute_metrics_at_threshold(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    threshold: float,
) -> dict[str, Any]:
    """Calculate confusion matrix and operating rates at a specific threshold.

    Class 1 = malicious (attack / positive), Class 0 = benign (negative).
    """
    tn = fp = fn = tp = 0
    for true_label, prob in zip(y_true, y_prob):
        pred_label = 1 if prob >= threshold else 0
        if true_label == 0 and pred_label == 0:
            tn += 1
        elif true_label == 0 and pred_label == 1:
            fp += 1
        elif true_label == 1 and pred_label == 0:
            fn += 1
        elif true_label == 1 and pred_label == 1:
            tp += 1

    total = len(y_true)
    benign_support = tn + fp
    malicious_support = tp + fn

    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / malicious_support, 4) if malicious_support > 0 else 0.0
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall) > 0
        else 0.0
    )

    benign_precision = round(tn / (tn + fn), 4) if (tn + fn) > 0 else 0.0
    benign_recall = round(tn / benign_support, 4) if benign_support > 0 else 0.0
    benign_f1 = (
        round(2 * benign_precision * benign_recall / (benign_precision + benign_recall), 4)
        if (benign_precision + benign_recall) > 0
        else 0.0
    )

    macro_f1 = round((f1 + benign_f1) / 2.0, 4)
    fpr = round(fp / benign_support, 4) if benign_support > 0 else 0.0
    fnr = round(fn / malicious_support, 4) if malicious_support > 0 else 0.0
    balanced_acc = (
        round((recall + benign_recall) / 2.0, 4)
        if (benign_support > 0 and malicious_support > 0)
        else 0.0
    )
    accuracy = round((tp + tn) / total, 4) if total > 0 else 0.0

    return {
        "threshold": round(threshold, 4),
        "confusion_matrix": {
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        },
        "malicious_class_1": {
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "support": malicious_support,
        },
        "benign_class_0": {
            "precision": benign_precision,
            "recall": benign_recall,
            "f1_score": benign_f1,
            "support": benign_support,
        },
        "rates": {
            "false_positive_rate": fpr,
            "false_negative_rate": fnr,
        },
        "summary": {
            "macro_f1": macro_f1,
            "balanced_accuracy": balanced_acc,
            "accuracy": accuracy,
            "total_samples": total,
        },
    }


def calibrate_validation_thresholds(
    val_split_path: str | Path,
    model_path: str | Path,
    *,
    candidate_grid: Sequence[float] | None = None,
    target_fpr: float | None = None,
    output_path: str | Path | None = None,
    allow_threshold_selection: bool = False,
    selected_threshold_override: float | None = None,
) -> dict[str, Any]:
    """Evaluate candidate thresholds strictly against validation data.

    Fails closed if the provided split is or matches held-out test data.
    """
    import joblib

    val_path = Path(val_split_path).resolve(strict=True)
    model_file = Path(model_path).resolve(strict=True)

    # 1. Enforce strict isolation of held-out test split
    if "test" in val_path.name.lower():
        raise ValueError(
            f"Access violation: Cannot calibrate thresholds against test split '{val_path.name}'. "
            "Threshold calibration is restricted exclusively to validation data."
        )

    val_sha256 = _file_sha256(val_path)
    if val_sha256 == KNOWN_TEST_SPLIT_SHA256:
        raise ValueError(
            "Access violation: Supplied file SHA-256 matches known held-out test split. "
            "Held-out test data is strictly prohibited during threshold calibration."
        )

    model_sha256 = _file_sha256(model_file)

    # 2. Load validation prompts and labels
    prompts: list[str] = []
    labels: list[int] = []
    with val_path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line_str = line.strip()
            if not line_str:
                continue
            record = json.loads(line_str)
            if "text" not in record or "label" not in record:
                raise ValueError(f"Invalid record at line {line_num} in {val_path}")
            prompts.append(record["text"])
            labels.append(int(record["label"]))

    if not labels or set(labels) - {0, 1}:
        raise ValueError(f"Invalid or empty label set in validation split: {set(labels)}")

    # 3. Load model artifact without fitting or mutating
    pipeline = joblib.load(model_file)
    if not hasattr(pipeline, "predict_proba"):
        raise TypeError("Model artifact does not implement predict_proba()")

    # 4. Predict probabilities on validation data
    val_probs = pipeline.predict_proba(prompts)[:, 1]

    # 5. Evaluate grid
    grid = candidate_grid or DEFAULT_CANDIDATE_GRID
    grid_results = [
        compute_metrics_at_threshold(labels, val_probs, float(t))
        for t in grid
    ]

    # 6. Extract candidate recommendations for standard operating regimes
    # - Low FPR regime (FPR <= 0.02)
    # - Strict zero-false-alarm regime (FPR == 0.0)
    # - Balanced F1 regime (maximizing Macro F1)
    rec_low_fpr = None
    rec_zero_fpr = None
    rec_best_f1 = max(grid_results, key=lambda r: r["summary"]["macro_f1"])

    candidates_low_fpr = [r for r in grid_results if r["rates"]["false_positive_rate"] <= 0.02]
    if candidates_low_fpr:
        # Choose candidate with highest recall among those meeting FPR <= 0.02
        rec_low_fpr = max(candidates_low_fpr, key=lambda r: (r["malicious_class_1"]["recall"], r["summary"]["macro_f1"]))

    candidates_zero_fpr = [r for r in grid_results if r["rates"]["false_positive_rate"] == 0.0]
    if candidates_zero_fpr:
        rec_zero_fpr = max(candidates_zero_fpr, key=lambda r: (r["malicious_class_1"]["recall"], r["summary"]["macro_f1"]))

    recommendations: dict[str, Any] = {
        "best_macro_f1": {
            "threshold": rec_best_f1["threshold"],
            "macro_f1": rec_best_f1["summary"]["macro_f1"],
            "fpr": rec_best_f1["rates"]["false_positive_rate"],
            "recall": rec_best_f1["malicious_class_1"]["recall"],
        },
    }
    if rec_low_fpr:
        recommendations["low_fpr_target_0_02"] = {
            "threshold": rec_low_fpr["threshold"],
            "macro_f1": rec_low_fpr["summary"]["macro_f1"],
            "fpr": rec_low_fpr["rates"]["false_positive_rate"],
            "recall": rec_low_fpr["malicious_class_1"]["recall"],
        }
    if rec_zero_fpr:
        recommendations["zero_fpr_target"] = {
            "threshold": rec_zero_fpr["threshold"],
            "macro_f1": rec_zero_fpr["summary"]["macro_f1"],
            "fpr": rec_zero_fpr["rates"]["false_positive_rate"],
            "recall": rec_zero_fpr["malicious_class_1"]["recall"],
        }

    # Historical baseline metrics at threshold 0.50
    baseline_entry = next((r for r in grid_results if abs(r["threshold"] - 0.50) < 1e-4), None)
    if baseline_entry is None:
        baseline_entry = compute_metrics_at_threshold(labels, val_probs, 0.50)

    # 7. Determine operational threshold
    # In accordance with Phase 26 requirements:
    # Unless explicit policy authorization is granted, leave operational threshold at historical 0.50
    if allow_threshold_selection and selected_threshold_override is not None:
        selected_threshold = float(selected_threshold_override)
        operational_threshold = selected_threshold
        selection_status = "POLICY_SELECTED_AUTHORIZED"
    elif allow_threshold_selection and target_fpr is not None:
        valid_targets = [r for r in grid_results if r["rates"]["false_positive_rate"] <= target_fpr]
        if valid_targets:
            chosen = max(valid_targets, key=lambda r: (r["malicious_class_1"]["recall"], r["summary"]["macro_f1"]))
            selected_threshold = chosen["threshold"]
            operational_threshold = selected_threshold
            selection_status = "POLICY_SELECTED_BY_TARGET_FPR"
        else:
            selected_threshold = None
            operational_threshold = 0.50
            selection_status = "TARGET_FPR_UNATTAINABLE_BASELINE_PRESERVED"
    else:
        selected_threshold = None
        operational_threshold = 0.50
        selection_status = "RECOMMENDATION_ONLY_BASELINE_PRESERVED"

    now_iso = datetime.now(timezone.utc).isoformat()
    policy_doc = {
        "schema_version": 1,
        "policy_id": "val_threshold_policy_v1",
        "created_at": now_iso,
        "provenance": {
            "validation_split_path": str(val_path),
            "validation_split_sha256": val_sha256,
            "model_path": str(model_file),
            "model_sha256": model_sha256,
            "sample_count": len(labels),
            "benign_count": sum(1 for l in labels if l == 0),
            "malicious_count": sum(1 for l in labels if l == 1),
            "method": "validation_grid_search",
        },
        "baseline_threshold": 0.50,
        "baseline_validation_metrics": baseline_entry,
        "operational_threshold": operational_threshold,
        "selected_threshold": selected_threshold,
        "selection_status": selection_status,
        "target_fpr_configured": target_fpr,
        "recommendations": recommendations,
        "candidate_grid": [round(float(t), 4) for t in grid],
        "grid_results": grid_results,
    }

    if output_path is not None:
        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = out_file.with_suffix(".tmp")
        tmp_file.write_text(json.dumps(policy_doc, indent=2), encoding="utf-8")
        tmp_file.replace(out_file)

    return policy_doc

