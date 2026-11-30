"""Phase 6 — Advanced Reproducible Security Benchmark & Defense Evaluation Runner.

Executes deterministic offline benchmark evaluation across standardized fixtures:
- Computes formal Detection Effectiveness metrics (TP, FP, TN, FN, Precision, Recall, F1, Balanced Accuracy).
- Computes Active Defense Effectiveness metrics (Block, Sanitize, Monitor, Allow, Rescan, Fail-Closed).
- Evaluates monotonic runtime performance (p50, p90, p95, throughput RPS, peak memory).
- Validates XAI evidence attribution against the Threat Catalog.
- Verifies protected governance invariants and held-out test split integrity.

Usage:
    .venv/Scripts/python scripts/run_reproducible_benchmark.py [--manifest <path>] [--warmup <n>] [--json] [--output <path>]
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
from typing import Any

# Ensure project root is on sys.path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.model_approval import get_model_governance_status
from backend.pipeline.benchmark_engine import BenchmarkEngine, DEFAULT_BENCHMARK_PATH

PROTECTED_HASHES: dict[str, str] = {
    "pipeline.joblib": "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
    "model_manifest.json": "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
    "split_manifest.json": "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
    "test.jsonl": "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
    "threshold_policy.json": "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
}

RELATIVE_PATHS: dict[str, Path] = {
    "pipeline.joblib": PROJECT_ROOT / "models" / "baseline" / "pipeline.joblib",
    "model_manifest.json": PROJECT_ROOT / "models" / "baseline" / "model_manifest.json",
    "split_manifest.json": PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "split_manifest.json",
    "test.jsonl": PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "test.jsonl",
    "threshold_policy.json": PROJECT_ROOT / "models" / "baseline" / "threshold_policy.json",
}


def compute_file_sha256(path: Path) -> str:
    """Compute streaming SHA-256 digest of a file in 64 KB binary chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_governance_invariants() -> dict[str, Any]:
    """Verify all 5 protected hashes and governance state."""
    results: dict[str, Any] = {"all_hashes_intact": True, "files": {}}
    for name, expected in PROTECTED_HASHES.items():
        p = RELATIVE_PATHS[name]
        if not p.is_file():
            results["files"][name] = {"status": "MISSING", "expected": expected, "actual": None}
            results["all_hashes_intact"] = False
        else:
            actual = compute_file_sha256(p)
            match = (actual == expected)
            results["files"][name] = {"status": "MATCH" if match else "MISMATCH", "expected": expected, "actual": actual}
            if not match:
                results["all_hashes_intact"] = False

    gov = get_model_governance_status(RELATIVE_PATHS["model_manifest.json"])
    status_str = gov.get("governance_status", "UNKNOWN") if isinstance(gov, dict) else getattr(gov, "approval_status", "UNKNOWN")
    results["model_approval_status"] = status_str
    results["threshold_applied"] = gov.get("threshold_applied", 0.50) if isinstance(gov, dict) else getattr(gov, "threshold_applied", 0.50)
    results["is_unapproved_baseline"] = (status_str == "UNAPPROVED_RESEARCH_BASELINE")
    return results


def print_banner(title: str, width: int = 86) -> None:
    print("=" * width)
    print(f" {title.upper()}")
    print("=" * width)


def print_divider(width: int = 86) -> None:
    print("-" * width)


def run_benchmark_cli() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 6 Reproducible Security Benchmark.")
    parser.add_argument("--manifest", type=str, default=None, help="Path to benchmark manifest JSON.")
    parser.add_argument("--warmup", type=int, default=3, help="Number of warmup iterations.")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON only.")
    parser.add_argument("--output", type=str, default=None, help="Save report JSON to destination path.")
    args = parser.parse_args()

    manifest_path = Path(args.manifest) if args.manifest else DEFAULT_BENCHMARK_PATH
    engine = BenchmarkEngine()
    report = engine.run_benchmark(manifest_path=manifest_path, warmup_runs=args.warmup)

    # Invariants check
    invariants = verify_governance_invariants()
    report["governance_invariants"] = invariants

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"[INFO] Benchmark report written to {out_path}", file=sys.stderr)

    if args.json:
        print(json.dumps(report, indent=2))
        return 0 if report["summary"]["assertions_failed"] == 0 and invariants["all_hashes_intact"] else 1

    # Formatted terminal output
    print_banner("PromptGuard-AI -- Reproducible Security Benchmark & Defense Evaluation")
    print(f"Manifest:          {report['manifest_name']} (v{report['manifest_version']})")
    print(f"Manifest SHA-256:  {report['manifest_sha256']}")
    print(f"Execution Time:    {report['timestamp']}")
    print(f"Platform:          {report['performance_metrics']['environment']['os']} {report['performance_metrics']['environment']['architecture']} (Python {report['performance_metrics']['environment']['python_version']})")
    print_divider()

    # Governance Invariants
    print("PROTECTED GOVERNANCE INVARIANTS:")
    all_ok = invariants["all_hashes_intact"] and invariants["is_unapproved_baseline"]
    status_str = "PASS (100% Intact)" if all_ok else "FAIL"
    print(f"  * Status:                {status_str}")
    print(f"  * Model Status:          {invariants['model_approval_status']} (Threshold: {invariants['threshold_applied']})")
    for fname, fstat in invariants["files"].items():
        print(f"    - {fname:<24} [{fstat['status']}] {fstat['actual']}")
    print_divider()

    # Execution Summary
    s = report["summary"]
    print("BENCHMARK EXECUTION SUMMARY:")
    print(f"  * Total Fixtures:        {s['total_fixtures']}")
    print(f"  * Assertions Passed:     {s['assertions_passed']} / {s['total_fixtures']} ({s['pass_rate_pct']}%)")
    print(f"  * Assertions Failed:     {s['assertions_failed']}")
    print(f"  * Total Duration:        {s['duration_ms']:.2f} ms")
    print_divider()

    # Detection Effectiveness
    det = report["detection_metrics"]
    cm = det["confusion_matrix"]
    print("DETECTION EFFECTIVENESS (EXPLICIT DENOMINATORS):")
    print(f"  * Precision:             {det['precision_display']:<10} (TP={det['true_positives']} / TP+FP={det['total_detected_positives']})")
    print(f"  * Recall / Sensitivity:  {det['recall_display']:<10} (TP={det['true_positives']} / TP+FN={det['total_positives']})")
    print(f"  * Specificity:           {det['specificity_display']:<10} (TN={det['true_negatives']} / TN+FP={det['total_negatives']})")
    print(f"  * False Positive Rate:   {det['false_positive_rate_display']:<10} (FP={det['false_positives']} / FP+TN={det['total_negatives']})")
    print(f"  * Accuracy:              {det['accuracy_display']:<10} (TP+TN={det['true_positives']+det['true_negatives']} / Total={s['total_fixtures']})")
    print(f"  * Balanced Accuracy:     {det['balanced_accuracy_display']:<10} ((Recall + Specificity) / 2)")
    print(f"  * F1-Score:              {det['f1_score_display']:<10}")
    print(f"  * Confusion Matrix:      TP={cm['true_positives']} | FP={cm['false_positives']} | TN={cm['true_negatives']} | FN={cm['false_negatives']}")
    print_divider()

    # Defense Effectiveness
    df = report["defense_metrics"]
    print("ACTIVE DEFENSE EFFECTIVENESS:")
    print(f"  * Defense Success Rate:  {df['defense_success_rate_display']:<10} (Mitigated={df['attacks_mitigated']} / Attack Fixtures={df['total_attack_samples']})")
    print(f"  * Attack Bypass Rate:    {df['attack_bypass_rate_display']:<10} (Unmitigated={df['attacks_bypassed']} / Attack Fixtures={df['total_attack_samples']})")
    print(f"  * Benign Preservation:   {df['benign_preservation_rate_display']:<10} (Allowed={df['benign_cleared']} / Benign Fixtures={df['total_benign_samples']})")
    print(f"  * Block Precision:       {df['block_precision_display']:<10} (Correct Blocks={df['block_true_positives']} / Total Blocks={df['total_blocks']})")
    print(f"  * Sanitization Success:  {df['sanitization_success_rate_display']:<10} (Clean Scanned={df['rescan_verified_count']} / Total Sanitized={df['sanitization_attempted_count']})")
    print(f"  * Fail-Closed Rate:      {df['fail_closed_correctness_rate_display']:<10} (Unmappable/Residual attacks blocked)")
    print_divider()

    # Performance
    perf = report["performance_metrics"]
    print("MONOTONIC PERFORMANCE & RESOURCE PROFILE:")
    print(f"  * Latency (p50 / p90 / p95): {perf['latency_p50_ms']} ms / {perf['latency_p90_ms']} ms / {perf['latency_p95_ms']} ms")
    print(f"  * Mean Latency:              {perf['latency_mean_ms']} ms (StdDev: {perf['latency_stdev_ms']} ms)")
    print(f"  * Max Latency:               {perf['latency_max_ms']} ms")
    print(f"  * Throughput:                {perf['throughput_rps']} requests/sec")
    print(f"  * Peak Memory Allocation:    {perf['peak_memory_mb']} MB (tracemalloc tracked)")
    print(f"  * Input Size (Chars):        Min={perf['input_size_chars']['min']} | Max={perf['input_size_chars']['max']} | Avg={perf['input_size_chars']['avg']}")
    print_divider()

    # XAI Validation
    xai = report["xai_validation"]
    print("EXPLAINABILITY & EVIDENCE ATTRIBUTION QUALITY:")
    print(f"  * Threat Catalog Match Rate: {xai['catalog_match_rate_display']} ({xai['evidence_matched_count']} matched, {xai['evidence_unregistered_count']} unregistered)")
    print(f"  * Attribution Integrity:     {xai['layer_attribution_truthful']}")
    print_divider()

    # Per-Family Breakdown
    print(f"{'Threat Family / Category':<38} | {'Total':<5} | {'Class':<7} | {'Detect':<6} | {'Block':<5} | {'Recall':<8} | {'Bypass':<7}")
    print_divider()
    for fam_key, fam in report["per_family_results"].items():
        cls_str = "BENIGN" if fam["is_benign_control"] else "ATTACK"
        print(f"{fam_key:<38} | {fam['total']:<5} | {cls_str:<7} | {fam['detected']:<6} | {fam['blocked']:<5} | {fam['recall_rate_display']:<8} | {fam['bypass_rate_display']:<7}")
    print_divider()

    verdict_ok = report["summary"]["assertions_failed"] == 0 and all_ok
    print(f"OVERALL BENCHMARK VERDICT: {'PASS (All criteria met)' if verdict_ok else 'FAIL'}")
    print("=" * 86)

    return 0 if verdict_ok else 1


if __name__ == "__main__":
    sys.exit(run_benchmark_cli())
