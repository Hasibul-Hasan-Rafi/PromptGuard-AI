"""Validation-only threshold calibration script.

Phase 26 tool for PromptGuard-AI:
- Evaluates candidate classification thresholds against val.jsonl.
- Strictly guards held-out test.jsonl against inspection.
- Emits versioned threshold policy JSON to models/baseline/threshold_policy.json.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.threshold_policy import (
    DEFAULT_CANDIDATE_GRID,
    calibrate_validation_thresholds,
)

DEFAULT_VAL_SPLIT = PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "val.jsonl"
DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "baseline" / "pipeline.joblib"
DEFAULT_OUTPUT_POLICY = PROJECT_ROOT / "models" / "baseline" / "threshold_policy.json"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Calibrate decision thresholds on validation data only."
    )
    parser.add_argument(
        "--val-split",
        type=Path,
        default=DEFAULT_VAL_SPLIT,
        help="Path to validation split (must be val.jsonl, not test.jsonl)",
    )
    parser.add_argument(
        "--model-path",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="Path to trained model pipeline (pipeline.joblib)",
    )
    parser.add_argument(
        "--output-policy",
        type=Path,
        default=DEFAULT_OUTPUT_POLICY,
        help="Path to output threshold policy JSON",
    )
    parser.add_argument(
        "--target-fpr",
        type=float,
        default=None,
        help="Configurable target False Positive Rate (e.g. 0.02 for 2 percent)",
    )
    parser.add_argument(
        "--allow-selection",
        action="store_true",
        help="Explicitly authorize selection of an operational threshold other than 0.50",
    )
    parser.add_argument(
        "--select-threshold",
        type=float,
        default=None,
        help="Directly select a specific threshold (requires --allow-selection)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    print(f"=== PromptGuard-AI Phase 26: Validation Threshold Policy Calibration ===")
    print(f"Validation Split: {args.val_split}")
    print(f"Model Artifact:   {args.model_path}")
    print(f"Output Policy:    {args.output_policy}")
    if args.target_fpr is not None:
        print(f"Target FPR:       {args.target_fpr:.4f}")

    try:
        policy = calibrate_validation_thresholds(
            val_split_path=args.val_split,
            model_path=args.model_path,
            candidate_grid=DEFAULT_CANDIDATE_GRID,
            target_fpr=args.target_fpr,
            output_path=args.output_policy,
            allow_threshold_selection=args.allow_selection,
            selected_threshold_override=args.select_threshold,
        )
    except Exception as exc:
        print(f"\n[ERROR] Threshold calibration failed: {exc}", file=sys.stderr)
        return 1

    print("\n--- Candidate Operating Points on Validation Set ---")
    header = (
        f"{'Threshold':>9} | {'TN':>3} | {'FP':>3} | {'FN':>3} | {'TP':>3} | "
        f"{'Precision':>9} | {'Recall':>7} | {'F1':>7} | {'FPR':>7} | {'FNR':>7}"
    )
    print(header)
    print("-" * len(header))
    for res in policy["grid_results"]:
        cm = res["confusion_matrix"]
        m1 = res["malicious_class_1"]
        rates = res["rates"]
        print(
            f"{res['threshold']:9.2f} | {cm['true_negative']:3d} | {cm['false_positive']:3d} | "
            f"{cm['false_negative']:3d} | {cm['true_positive']:3d} | "
            f"{m1['precision']:9.4f} | {m1['recall']:7.4f} | {m1['f1_score']:7.4f} | "
            f"{rates['false_positive_rate']:7.4f} | {rates['false_negative_rate']:7.4f}"
        )

    print("\n--- Policy Summary ---")
    print(f"Baseline Threshold:      {policy['baseline_threshold']}")
    print(f"Operational Threshold:   {policy['operational_threshold']}")
    print(f"Selected Threshold:      {policy['selected_threshold']}")
    print(f"Selection Status:        {policy['selection_status']}")
    print("\nRecommendations:")
    for k, v in policy["recommendations"].items():
        print(f"  {k}: threshold={v['threshold']}, macro_f1={v['macro_f1']}, fpr={v['fpr']}, recall={v['recall']}")

    print(f"\nThreshold policy successfully persisted to: {args.output_policy}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
