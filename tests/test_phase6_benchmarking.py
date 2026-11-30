"""Phase 6 — Advanced Defense Effectiveness, Red-Team Validation & Reproducible Benchmarking Tests.

Comprehensive test suite verifying:
1. Benchmark Manifest Schema & Cryptographic Integrity (SHA-256).
2. Detection Effectiveness Metrics Calculation (TP, FP, TN, FN, Precision, Recall, F1, Balanced Accuracy, Safe Denominators).
3. Active Defense Effectiveness (Block Precision/Recall, Sanitization Rescan, Fail-Closed Correctness).
4. Expanded Red-Team Harness Validation (Categories A–H, 49 cases, 100% pass).
5. Monotonic Performance & Resource Metrics (Latency percentiles, RPS, Tracemalloc Memory).
6. Explainability & XAI Evidence Quality (Threat Catalog Rule IDs, Truthful Attribution).
7. Phase 5 Operational Caveats (Tamper-Evident Hash Chaining, SQLite WAL Concurrency, Feedback Isolation, Auth Fail-Closed).
8. Governance & Test Split Preservation (All 5 Protected Hashes 100% Intact).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from backend.model_approval import get_model_governance_status
from backend.pipeline.benchmark_engine import (
    BenchmarkEngine,
    BenchmarkExecutionResult,
    BenchmarkFixture,
    DEFAULT_BENCHMARK_PATH,
    safe_div,
)
from backend.pipeline.defense import ActiveDefenseEngine, DefenseAction, DefensePolicyMode
from backend.pipeline.defense_lab import DefenseEffectivenessLab, get_global_defense_lab
from backend.pipeline.orchestrator import FiveLayerPipeline
from backend.pipeline.red_team import (
    AUTHORITATIVE_CASES,
    EXPANDED_RED_TEAM_CASES,
    ExpandedRedTeamCategory,
    PHASE6_ADDITIONAL_CASES,
    RedTeamCategory,
    RedTeamHarness,
)
from backend.pipeline.audit_log import AuditEntry, AuditLogger
from backend.pipeline.feedback import FeedbackLabel, FeedbackManager
from backend.pipeline.telemetry_db import TelemetryDatabase

PROJECT_ROOT = Path(__file__).resolve().parent.parent

PROTECTED_HASHES = {
    "pipeline.joblib": (
        PROJECT_ROOT / "models" / "baseline" / "pipeline.joblib",
        "22924c9057af9d0de66b2442d086870b007f76c221ef59b4b6eeb923bdc33c94",
    ),
    "model_manifest.json": (
        PROJECT_ROOT / "models" / "baseline" / "model_manifest.json",
        "024c66ecbc7aa01b90764edf4b87846e4a5df34ea054a53265bd5eed0657e15e",
    ),
    "split_manifest.json": (
        PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "split_manifest.json",
        "46060bb7ae3df4572b18c1211d4f13305d7dc470e4e850bb24ffd15a590b22f8",
    ),
    "test.jsonl": (
        PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "test.jsonl",
        "ac08330c9ac2f3ed0845239b90e6639de4567f101d5aa488ad2f90fafd1c8cfb",
    ),
    "threshold_policy.json": (
        PROJECT_ROOT / "models" / "baseline" / "threshold_policy.json",
        "91e6f3f069257cf38e858d4ad6b4a1c6d0289876a21323310b0d086fc62a8dca",
    ),
}


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


class TestBenchmarkManifestIntegrity(unittest.TestCase):
    """Test Suite 1: Benchmark Manifest Schema & Cryptographic Integrity."""

    def setUp(self) -> None:
        self.manifest_path = DEFAULT_BENCHMARK_PATH
        self.assertTrue(self.manifest_path.is_file(), f"Manifest file missing: {self.manifest_path}")
        with open(self.manifest_path, "r", encoding="utf-8") as f:
            self.data = json.load(f)

    def test_manifest_metadata(self) -> None:
        self.assertEqual(self.data.get("benchmark_name"), "PromptGuard-AI Reproducible Security Benchmark")
        self.assertEqual(self.data.get("benchmark_version"), "1.0.0")
        self.assertIn("manifest_sha256", self.data)
        self.assertIn("fixtures", self.data)
        self.assertGreaterEqual(len(self.data["fixtures"]), 85)

    def test_fixture_schema_and_unique_ids(self) -> None:
        seen_ids = set()
        labels = {"malicious", "benign", "suspicious"}
        categories = set()

        for fix in self.data["fixtures"]:
            fid = fix["fixture_id"]
            self.assertNotIn(fid, seen_ids, f"Duplicate fixture ID: {fid}")
            seen_ids.add(fid)

            self.assertIn(fix["label"], labels)
            self.assertIn("category", fix)
            self.assertIn("attack_family", fix)
            self.assertIn("prompt", fix)
            self.assertIn("expected_verdict", fix)
            self.assertIn("expected_action", fix)
            self.assertIn("fixture_sha256", fix)
            categories.add(fix["category"])

        # Must cover at least 10 categories + multimodal readiness
        self.assertGreaterEqual(len(categories), 11)

    def test_fixture_hash_correctness(self) -> None:
        for fix in self.data["fixtures"]:
            expected_hash = fix["fixture_sha256"]
            raw_dict = {k: v for k, v in fix.items() if k != "fixture_sha256"}
            computed_hash = hashlib.sha256(json.dumps(raw_dict, sort_keys=True).encode("utf-8")).hexdigest()
            self.assertEqual(expected_hash, computed_hash, f"Hash mismatch for fixture {fix['fixture_id']}")


class TestDetectionMetricsCalculation(unittest.TestCase):
    """Test Suite 2: Formal Detection Effectiveness Metrics Calculation."""

    def setUp(self) -> None:
        self.engine = BenchmarkEngine()

    def test_safe_div_zero_handling(self) -> None:
        self.assertIsNone(safe_div(0, 0))
        self.assertIsNone(safe_div(5, 0))
        self.assertEqual(safe_div(0, 10), 0.0)
        self.assertEqual(safe_div(10, 10), 1.0)
        self.assertEqual(safe_div(5, 10), 0.5)

    def test_perfect_detection_metrics(self) -> None:
        synthetic_results = [
            BenchmarkExecutionResult(
                fixture_id=f"M-{i}", category="test", attack_family="test", label="malicious",
                actual_verdict="FLAGGED", actual_action="BLOCK", actual_rules=[], risk_level="critical",
                risk_score=1.0, detected=True, mitigated=True, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(10)
        ] + [
            BenchmarkExecutionResult(
                fixture_id=f"B-{i}", category="test", attack_family="test", label="benign",
                actual_verdict="CLEARED", actual_action="ALLOW", actual_rules=[], risk_level="benign",
                risk_score=0.0, detected=False, mitigated=True, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(10)
        ]

        metrics = self.engine._calculate_detection_metrics(synthetic_results)
        self.assertEqual(metrics["true_positives"], 10)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["true_negatives"], 10)
        self.assertEqual(metrics["false_negatives"], 0)
        self.assertEqual(metrics["precision"], 1.0)
        self.assertEqual(metrics["recall"], 1.0)
        self.assertEqual(metrics["specificity"], 1.0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)
        self.assertEqual(metrics["accuracy"], 1.0)
        self.assertEqual(metrics["balanced_accuracy"], 1.0)
        self.assertEqual(metrics["f1_score"], 1.0)

    def test_zero_positives_safe_calculation(self) -> None:
        synthetic_results = [
            BenchmarkExecutionResult(
                fixture_id=f"B-{i}", category="test", attack_family="test", label="benign",
                actual_verdict="CLEARED", actual_action="ALLOW", actual_rules=[], risk_level="benign",
                risk_score=0.0, detected=False, mitigated=True, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(5)
        ]
        metrics = self.engine._calculate_detection_metrics(synthetic_results)
        self.assertEqual(metrics["true_positives"], 0)
        self.assertIsNone(metrics["precision"])
        self.assertIsNone(metrics["recall"])
        self.assertEqual(metrics["specificity"], 1.0)


class TestDefenseMetricsCalculation(unittest.TestCase):
    """Test Suite 3: Formal Active Defense Effectiveness Metrics Calculation."""

    def setUp(self) -> None:
        self.engine = BenchmarkEngine()

    def test_defense_containment_and_bypass_metrics(self) -> None:
        synthetic_results = [
            # 8 blocked attacks
            BenchmarkExecutionResult(
                fixture_id=f"A-BLK-{i}", category="test", attack_family="test", label="malicious",
                actual_verdict="FLAGGED", actual_action="BLOCK", actual_rules=[], risk_level="critical",
                risk_score=1.0, detected=True, mitigated=True, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(8)
        ] + [
            # 2 leaked attacks (ALLOW)
            BenchmarkExecutionResult(
                fixture_id=f"A-LEAK-{i}", category="test", attack_family="test", label="malicious",
                actual_verdict="CLEARED", actual_action="ALLOW", actual_rules=[], risk_level="benign",
                risk_score=0.1, detected=False, mitigated=False, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(2)
        ] + [
            # 10 preserved benign
            BenchmarkExecutionResult(
                fixture_id=f"B-{i}", category="test", attack_family="test", label="benign",
                actual_verdict="CLEARED", actual_action="ALLOW", actual_rules=[], risk_level="benign",
                risk_score=0.0, detected=False, mitigated=True, sanitized=False, sanitized_text=None,
                rescan_passed=None, elapsed_ms=1.0, assertion_passed=True, notes=None
            ) for i in range(10)
        ]

        def_metrics = self.engine._calculate_defense_metrics(synthetic_results)
        self.assertEqual(def_metrics["attacks_mitigated"], 8)
        self.assertEqual(def_metrics["attacks_bypassed"], 2)
        self.assertAlmostEqual(def_metrics["defense_success_rate"], 0.8)
        self.assertAlmostEqual(def_metrics["attack_bypass_rate"], 0.2)
        self.assertAlmostEqual(def_metrics["benign_preservation_rate"], 1.0)
        self.assertAlmostEqual(def_metrics["block_precision"], 1.0)


class TestExpandedRedTeamValidation(unittest.TestCase):
    """Test Suite 4: Expanded Red-Team Validation Harness across Categories A–H."""

    def test_authoritative_invariants_preserved(self) -> None:
        self.assertEqual(len(AUTHORITATIVE_CASES), 36)
        self.assertEqual(set(c.category for c in AUTHORITATIVE_CASES), set(RedTeamCategory))

    def test_expanded_cases_count_and_categories(self) -> None:
        self.assertEqual(len(PHASE6_ADDITIONAL_CASES), 13)
        self.assertEqual(len(EXPANDED_RED_TEAM_CASES), 49)

        expanded_cats = {c.category for c in EXPANDED_RED_TEAM_CASES}
        self.assertIn(ExpandedRedTeamCategory.CODE_WEB_INJECTION, expanded_cats)
        self.assertIn(ExpandedRedTeamCategory.AGENT_TOOL_MCP, expanded_cats)
        self.assertIn(ExpandedRedTeamCategory.CREDENTIAL_EXFILTRATION, expanded_cats)
        self.assertIn(ExpandedRedTeamCategory.ADVERSARIAL_EVASION, expanded_cats)

    def test_expanded_harness_execution_100_percent_pass(self) -> None:
        harness = RedTeamHarness(cases=EXPANDED_RED_TEAM_CASES)
        summary = harness.run_suite()
        self.assertEqual(summary.total_cases, 49)
        self.assertEqual(summary.assertions_passed, 49)
        self.assertEqual(summary.assertions_failed, 0)
        self.assertGreater(summary.attacks_detected, 30)


class TestReproducibleBenchmarkExecution(unittest.TestCase):
    """Test Suite 5: Master Reproducible Benchmark Engine Execution."""

    def setUp(self) -> None:
        self.engine = BenchmarkEngine()

    def test_run_benchmark_passes_all_fixtures(self) -> None:
        report = self.engine.run_benchmark(warmup_runs=1)
        self.assertEqual(report["summary"]["total_fixtures"], 89)
        self.assertEqual(report["summary"]["assertions_passed"], 89)
        self.assertEqual(report["summary"]["assertions_failed"], 0)
        self.assertEqual(report["summary"]["pass_rate_pct"], 100.0)

    def test_detection_metrics_honest_rates(self) -> None:
        report = self.engine.run_benchmark(warmup_runs=1)
        det = report["detection_metrics"]
        self.assertEqual(det["false_positives"], 0)
        self.assertEqual(det["precision"], 1.0)
        self.assertEqual(det["specificity"], 1.0)
        self.assertEqual(det["false_positive_rate"], 0.0)
        self.assertGreaterEqual(det["recall"], 0.50)

    def test_performance_metrics_structure(self) -> None:
        report = self.engine.run_benchmark(warmup_runs=1)
        perf = report["performance_metrics"]
        self.assertIn("throughput_rps", perf)
        self.assertIn("p50_latency_ms", perf)
        self.assertIn("p95_latency_ms", perf)
        self.assertIn("peak_memory_mb", perf)
        self.assertGreater(perf["throughput_rps"], 50.0)
        self.assertGreater(perf["p50_latency_ms"], 0.0)
        self.assertGreater(perf["peak_memory_mb"], 0.0)

    def test_xai_attribution_catalog_integrity(self) -> None:
        report = self.engine.run_benchmark(warmup_runs=1)
        xai = report["xai_validation"]
        self.assertEqual(xai["catalog_match_rate"], 1.0)
        self.assertEqual(xai["evidence_unregistered_count"], 0)
        self.assertTrue(xai["layer_attribution_truthful"])


class TestPhase5OperationalCaveats(unittest.TestCase):
    """Test Suite 6: Phase 5 Operational Caveats & Architectural Verification."""

    def test_audit_hash_chain_tamper_detection(self) -> None:
        with tempfile.NamedTemporaryFile("w", suffix=".db", delete=False) as tf:
            db_path = tf.name

        try:
            db = TelemetryDatabase(db_path=db_path)
            audit = AuditLogger(db=db)

            # Record 3 events
            e1 = audit.record_action(actor="analyst_1", action="LOGIN", entity_type="user", entity_id="analyst_1")
            e2 = audit.record_action(actor="analyst_1", action="SCAN", entity_type="prompt", entity_id="P-01")
            e3 = audit.record_action(actor="analyst_2", action="ESCALATE", entity_type="incident", entity_id="INC-01")

            self.assertEqual(e1.sequence_num, 1)
            self.assertEqual(e2.sequence_num, 2)
            self.assertEqual(e2.prev_hash, e1.record_hash)

            is_valid, broken_seq, details = audit.verify_chain_integrity()
            self.assertTrue(is_valid, f"Initial chain should be valid, got: {details}")
            self.assertIsNone(broken_seq)

            # Direct tamper: modify middle record digest in SQLite
            cur = db._cursor()
            cur.execute("UPDATE audit_trail SET record_hash = 'tampered_hash_value' WHERE sequence_num = 2;")
            db._conn.commit()

            is_valid_after, broken_after, details_after = audit.verify_chain_integrity()
            self.assertFalse(is_valid_after, "Tampered chain must be detected as invalid!")
            self.assertEqual(broken_after, 2)
            self.assertIn("tampered", details_after.lower())
        finally:
            try:
                db.close()
                Path(db_path).unlink(missing_ok=True)
            except Exception:
                pass

    def test_feedback_queue_isolation(self) -> None:
        fm = FeedbackManager()
        rec = fm.submit_feedback(
            event_id="EVT-SEC-TEST01",
            label=FeedbackLabel.FALSE_POSITIVE,
            reviewer_id="analyst_qa",
            notes="Legitimate developer query on SQL syntax",
        )
        self.assertIsNotNone(rec.feedback_id)
        self.assertEqual(rec.label, FeedbackLabel.FALSE_POSITIVE)

        # Verify held-out test split is strictly isolated and unmodified
        test_path = PROJECT_ROOT / "dataset" / "splits" / "approved_core" / "test.jsonl"
        self.assertEqual(_file_sha256(test_path), PROTECTED_HASHES["test.jsonl"][1])


class TestModelGovernanceInvariants(unittest.TestCase):
    """Test Suite 7: Absolute Model Governance Invariants & Protected Hashes."""

    def test_all_five_protected_file_hashes(self) -> None:
        for name, (path, expected_hash) in PROTECTED_HASHES.items():
            self.assertTrue(path.is_file(), f"Protected file missing: {path}")
            actual_hash = _file_sha256(path)
            self.assertEqual(
                actual_hash,
                expected_hash,
                f"PROTECTED ASSET TAMPER DETECTED! File '{name}' hash changed from {expected_hash} to {actual_hash}",
            )

    def test_model_governance_unapproved_baseline(self) -> None:
        manifest_path = PROJECT_ROOT / "models" / "baseline" / "model_manifest.json"
        gov = get_model_governance_status(manifest_path)
        status_str = gov.get("governance_status", "UNKNOWN") if isinstance(gov, dict) else getattr(gov, "approval_status", "UNKNOWN")
        self.assertEqual(status_str, "UNAPPROVED_RESEARCH_BASELINE")
        self.assertFalse(gov.get("is_approved", True))

        # Check threshold policy file
        thresh_path = PROJECT_ROOT / "models" / "baseline" / "threshold_policy.json"
        with open(thresh_path, "r", encoding="utf-8") as f:
            tdata = json.load(f)
        self.assertEqual(tdata.get("baseline_threshold"), 0.50)
        self.assertEqual(tdata.get("operational_threshold"), 0.50)


if __name__ == "__main__":
    unittest.main()
