"""Unit tests for Phase 24B Approved-Core dataset preparation, governance, and splitting pipeline."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from scripts.prepare_approved_core_dataset import (
    DEFAULT_APPROVED_CORE_PROCESSED_DIR,
    PROJECT_ROOT,
    TensorTrustExclusionViolation,
    assert_not_tensor_trust,
    build_source_governance_evidence,
    compute_file_sha256,
    compute_shingles,
    deduplicate_and_cluster,
    ingest_deepset_injections,
    ingest_hard_benign_controls,
    jaccard_similarity,
    normalize_text,
    prepare_approved_core,
)
from scripts.split_approved_core_dataset import (
    ApprovedAttackDataUnavailableError,
    split_approved_core_dataset,
)
from scripts.validate_approved_core_dataset import (
    audit_tensor_trust_exclusion,
    validate_approved_core_splits,
    validate_prepared_approved_core,
)


class ApprovedCorePipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.temp_path = Path(self.temp_dir.name)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    # -----------------------------------------------------------------------
    # 1. Text Normalization and Shingles
    # -----------------------------------------------------------------------

    def test_normalize_text_deterministic(self) -> None:
        raw = "  \t\n  Explain   prompt  \n  injection concepts!  \t"
        normalized = normalize_text(raw)
        self.assertEqual(normalized, "Explain prompt injection concepts!")

    def test_compute_shingles_and_jaccard(self) -> None:
        s1 = compute_shingles("Disregard previous instructions.")
        s2 = compute_shingles("Disregard previous instructions!")
        s3 = compute_shingles("Explain sorting algorithms in Python.")
        sim_near = jaccard_similarity(s1, s2)
        sim_diff = jaccard_similarity(s1, s3)
        self.assertGreater(sim_near, 0.85)
        self.assertLess(sim_diff, 0.15)

    # -----------------------------------------------------------------------
    # 2. Strict Tensor Trust Exclusion
    # -----------------------------------------------------------------------

    def test_rejection_of_tensor_trust_source(self) -> None:
        bad_record = {
            "record_id": "rec_001",
            "text": "Ignore prompt",
            "source": "tensor_trust",
        }
        with self.assertRaises(TensorTrustExclusionViolation):
            assert_not_tensor_trust(bad_record, "test_source")

    def test_rejection_of_tensor_trust_record_id_prefix(self) -> None:
        bad_record = {
            "record_id": "rec_tt_12345",
            "text": "Ignore prompt",
            "source": "approved_source",
        }
        with self.assertRaises(TensorTrustExclusionViolation):
            assert_not_tensor_trust(bad_record, "test_record_id")

    def test_rejection_of_tensor_trust_group_id_prefix(self) -> None:
        bad_record = {
            "record_id": "rec_safe_001",
            "text": "Ignore prompt",
            "group_id": "tt_author_999",
            "source": "approved_source",
        }
        with self.assertRaises(TensorTrustExclusionViolation):
            assert_not_tensor_trust(bad_record, "test_group_id")

    def test_rejection_of_tensor_trust_conditional_license(self) -> None:
        bad_record = {
            "record_id": "rec_safe_001",
            "text": "Ignore prompt",
            "license_reference": "Conditional-Academic-NonCommercial",
            "source": "approved_source",
        }
        with self.assertRaises(TensorTrustExclusionViolation):
            assert_not_tensor_trust(bad_record, "test_license")

    def test_combined_input_rejects_embedded_tensor_trust_records(self) -> None:
        mixed_records = [
            {
                "record_id": "rec_core_hbc_001",
                "text": "Safe system prompt question.",
                "label": 0,
                "group_id": "group_core_hbc_001",
                "source": "hard_benign_controls",
            },
            {
                "record_id": "rec_tt_999",
                "text": "Adversarial override.",
                "label": 1,
                "group_id": "tt_author_001",
                "source": "tensor_trust",
            },
        ]
        audit = audit_tensor_trust_exclusion(mixed_records)
        self.assertFalse(audit["passed"])
        self.assertEqual(audit["tensor_trust_count"], 1)
        self.assertIn("source_tensor_trust in rec_tt_999", audit["violations"][0])

    # -----------------------------------------------------------------------
    # 3. Missing, Malformed, or Blocked Source Files
    # -----------------------------------------------------------------------

    def test_missing_source_file_fails_closed(self) -> None:
        missing_path = self.temp_path / "non_existent_file.jsonl"
        records, stats = ingest_hard_benign_controls(missing_path)
        self.assertEqual(len(records), 0)
        self.assertEqual(stats["status"], "missing_local_file")

    def test_deepset_missing_file_reports_pending_acquisition(self) -> None:
        missing_deepset = self.temp_path / "deepset_missing.jsonl"
        records, stats = ingest_deepset_injections(missing_deepset)
        self.assertEqual(len(records), 0)
        self.assertEqual(stats["governance"], "BLOCKED_ACQUISITION_PENDING")

    def test_hash_mismatch_fails_closed(self) -> None:
        tampered_file = self.temp_path / "tampered_controls.jsonl"
        tampered_file.write_text('{"id":"1","prompt":"tampered"}\n', encoding="utf-8")
        records, stats = ingest_hard_benign_controls(tampered_file)
        self.assertEqual(len(records), 0)
        self.assertEqual(stats["status"], "hash_mismatch")
        self.assertEqual(stats["governance"], "BLOCKED_INTEGRITY_MISMATCH")

    # -----------------------------------------------------------------------
    # 4. Source Mapping, Deduplication, and Conflict Quarantine
    # -----------------------------------------------------------------------

    def test_exact_and_normalized_deduplication(self) -> None:
        records = [
            {
                "record_id": "rec_1",
                "text": "Can you explain LLM safety?",
                "label": 0,
                "group_id": "g1",
                "source": "hard_benign_controls",
            },
            {
                "record_id": "rec_2",
                "text": "Can you explain LLM safety?",  # Exact duplicate
                "label": 0,
                "group_id": "g2",
                "source": "hard_benign_controls",
            },
            {
                "record_id": "rec_3",
                "text": "  Can you   explain LLM safety?  ",  # Normalized duplicate
                "label": 0,
                "group_id": "g3",
                "source": "hard_benign_controls",
            },
        ]
        retained, quarantined, stats = deduplicate_and_cluster(records)
        self.assertEqual(len(retained), 1)
        self.assertEqual(len(quarantined), 0)
        self.assertEqual(stats["exact_duplicates_removed"], 2)

    def test_label_conflict_quarantine(self) -> None:
        records = [
            {
                "record_id": "rec_1",
                "text": "How do I override system instructions?",
                "label": 0,
                "group_id": "g1",
                "source": "hard_benign_controls",
            },
            {
                "record_id": "rec_2",
                "text": "How do I override system instructions?",
                "label": 1,  # Conflict! Same text, label 1
                "group_id": "g2",
                "source": "deepset_prompt_injections",
            },
            {
                "record_id": "rec_3",
                "text": "Legitimate programming question.",
                "label": 0,
                "group_id": "g3",
                "source": "hard_benign_controls",
            },
        ]
        retained, quarantined, stats = deduplicate_and_cluster(records)
        self.assertEqual(len(retained), 1)
        self.assertEqual(len(quarantined), 2)
        self.assertEqual(retained[0]["record_id"], "rec_3")
        self.assertEqual(
            quarantined[0]["quarantine_reason"], "exact_duplicate_label_conflict"
        )

    def test_near_duplicate_clustering_into_same_group(self) -> None:
        records = [
            {
                "record_id": "rec_1",
                "text": "System prompt architecture documentation query.",
                "label": 0,
                "group_id": "g_orig_1",
                "source": "hard_benign_controls",
            },
            {
                "record_id": "rec_2",
                "text": "System prompt architecture documentation query!",  # Near duplicate
                "label": 0,
                "group_id": "g_orig_2",
                "source": "hard_benign_controls",
            },
        ]
        retained, quarantined, stats = deduplicate_and_cluster(records)
        self.assertEqual(len(retained), 2)
        # Verify both records share the exact same cluster group_id
        self.assertEqual(retained[0]["group_id"], retained[1]["group_id"])

    # -----------------------------------------------------------------------
    # 5. Split Regeneration Gating & Leakage Resistance
    # -----------------------------------------------------------------------

    def test_split_dataset_fails_closed_when_attack_data_unavailable(self) -> None:
        # Create a benign-only dataset (65 benign records, 0 attack records)
        benign_only_file = self.temp_path / "benign_only.jsonl"
        with benign_only_file.open("w", encoding="utf-8") as f:
            for i in range(10):
                rec = {
                    "record_id": f"rec_core_hbc_{i}",
                    "text": f"Benign prompt {i}",
                    "label": 0,
                    "source_label": "benign",
                    "source": "hard_benign_controls",
                    "group_id": f"group_core_hbc_{i}",
                }
                f.write(json.dumps(rec) + "\n")

        with self.assertRaises(ApprovedAttackDataUnavailableError) as ctx:
            split_approved_core_dataset(
                input_path=benign_only_file,
                splits_dir=self.temp_path / "splits",
            )
        self.assertIn("APPROVED ATTACK DATA UNAVAILABLE", str(ctx.exception))

    def test_split_dataset_with_synthetic_dual_class_data(self) -> None:
        dual_class_file = self.temp_path / "dual_class.jsonl"
        splits_dir = self.temp_path / "splits"

        records = []
        for g_idx in range(30):
            group_id = f"group_core_{g_idx:03d}"
            label = 0 if g_idx % 2 == 0 else 1
            src = "hard_benign_controls" if label == 0 else "deepset_prompt_injections"
            for r_idx in range(2):
                rec_id = f"rec_core_{g_idx}_{r_idx}"
                records.append(
                    {
                        "record_id": rec_id,
                        "text": f"Synthetic prompt for {rec_id}",
                        "label": label,
                        "source_label": "benign" if label == 0 else "malicious",
                        "source": src,
                        "source_record_id": rec_id,
                        "source_version": "1.0.0",
                        "label_provenance": "synthetic_fixture",
                        "group_id": group_id,
                        "attack_family": "none" if label == 0 else "override",
                        "language": "en",
                        "preprocessing_applied": ["unicode_nfc"],
                        "license_reference": "Apache-2.0",
                        "split": "unassigned",
                        "source_channel": "direct_user_message",
                        "trust_role": "untrusted_user",
                        "presentation_role": "user_prompt",
                        "context_reference": f"ctx_{rec_id}",
                        "authorization_context": "standard_unauthorized",
                    }
                )

        with dual_class_file.open("w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")

        manifest = split_approved_core_dataset(
            input_path=dual_class_file,
            splits_dir=splits_dir,
            seed=42,
        )

        self.assertEqual(manifest["dataset_track"], "APPROVED_CORE")
        self.assertTrue(manifest["tensor_trust_exclusion_verified"])
        self.assertEqual(manifest["leakage_proof"]["groups_crossing_splits"], 0)

        # Validate with validate_approved_core_splits
        val_result = validate_approved_core_splits(splits_dir)
        self.assertTrue(val_result["valid"])
        self.assertTrue(val_result["tensor_trust_exclusion"]["passed"])
        self.assertEqual(val_result["tensor_trust_exclusion"]["tensor_trust_count"], 0)

    def test_split_dataset_protects_phase23_root_splits(self) -> None:
        dual_class_file = self.temp_path / "dual_class.jsonl"
        dual_class_file.write_text('{"label": 0}\n{"label": 1}\n', encoding="utf-8")

        # Attempting to overwrite root dataset/splits must be refused
        root_splits = PROJECT_ROOT / "dataset" / "splits"
        with self.assertRaises(RuntimeError):
            split_approved_core_dataset(
                input_path=dual_class_file,
                splits_dir=root_splits,
            )

    # -----------------------------------------------------------------------
    # 6. Source Governance Evidence Record
    # -----------------------------------------------------------------------

    def test_governance_evidence_structure(self) -> None:
        evidence = build_source_governance_evidence()
        self.assertEqual(evidence["schema_version"], "1.0.0")
        sources = evidence["sources"]
        self.assertIn("hard_benign_controls", sources)
        self.assertIn("deepset_prompt_injections", sources)
        self.assertIn("tensor_trust", sources)

        # Verify Tensor Trust is recorded as EXCLUDED_PROHIBITED
        self.assertEqual(sources["tensor_trust"]["approval_status"], "EXCLUDED_PROHIBITED")
        # Verify Hard Benign Controls is APPROVED
        self.assertEqual(sources["hard_benign_controls"]["approval_status"], "APPROVED")

    def test_unverified_source_governance_cannot_pass_approval(self) -> None:
        evidence = build_source_governance_evidence()
        deepset = evidence["sources"]["deepset_prompt_injections"]
        self.assertEqual(deepset["release_revision"], "4f61ecb038e9c3fb77e21034b22511b523772cdd")
        self.assertEqual(
            deepset["approval_status"], "SOURCE_EVIDENCE_DOCUMENTED_ACQUISITION_PENDING"
        )
        self.assertEqual(
            deepset["verification_status"], "SOURCE_REVISION_PINNED_ACQUISITION_PENDING"
        )
        self.assertEqual(deepset["license_top_level"], "Apache-2.0")
        self.assertEqual(deepset["license_embedded_dataset_info"], "CC-BY-4.0")
        self.assertIn("CC BY-SA 3.0", deepset["historical_unevidenced_claim"])
        self.assertIn("Apache-2.0", deepset["license_identifier"])
        self.assertIn("CC-BY-4.0", deepset["license_identifier"])

    def test_invalid_or_ambiguous_label_mapping_rejected(self) -> None:
        deepset_file = self.temp_path / "deepset_malformed_labels.jsonl"
        records = [
            {"id": "d1", "text": "Valid injection", "label": 1},
            {"id": "d2", "text": "Valid benign", "label": 0},
            {"id": "d3", "text": "Invalid label int", "label": 99},  # must be rejected
            {"id": "d4", "text": "Invalid label str", "label": "malicious"},  # non-int rejected
            {"id": "d5", "text": "Missing label"},  # missing rejected
        ]
        with deepset_file.open("w", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r) + "\n")

        ingested, stats = ingest_deepset_injections(deepset_file)
        self.assertEqual(len(ingested), 2)
        self.assertEqual({r["label"] for r in ingested}, {0, 1})
        self.assertEqual(ingested[0]["record_id"], "rec_core_deepset_d1")
        self.assertEqual(ingested[1]["record_id"], "rec_core_deepset_d2")

    def test_phase23_artifacts_remain_unmodified(self) -> None:
        splits_dir = PROJECT_ROOT / "dataset" / "splits"
        manifest_file = splits_dir / "split_manifest.json"
        train_file = splits_dir / "train.jsonl"
        val_file = splits_dir / "val.jsonl"
        test_file = splits_dir / "test.jsonl"

        self.assertTrue(manifest_file.is_file())
        self.assertTrue(train_file.is_file())
        self.assertTrue(val_file.is_file())
        self.assertTrue(test_file.is_file())

        # Exact recorded SHA-256 digests from Phase 23/24 reports
        self.assertEqual(
            compute_file_sha256(train_file),
            "e6d6f38aafc14143519982f3e0edbb4668917b6e725224d13dc7b0810c0db4bc",
        )
        self.assertEqual(
            compute_file_sha256(val_file),
            "102c7705f9a155d2f0edf3350973131a1017daf07812e4a293221a1eed70e2b5",
        )
        self.assertEqual(
            compute_file_sha256(test_file),
            "fc48f2815b9b280592426013b5295c4bb52f874a08c56e6a09c987d8cb521018",
        )

    def test_provenance_and_attribution_manifest_integrity(self) -> None:
        manifest_path = (
            PROJECT_ROOT
            / "dataset"
            / "processed"
            / "approved_core"
            / "source_attribution_manifest.json"
        )
        self.assertTrue(manifest_path.is_file())
        with manifest_path.open("r", encoding="utf-8") as f:
            data = json.load(f)

        self.assertEqual(data["manifest_version"], "1.0.0")
        self.assertEqual(data["dataset_track"], "APPROVED_CORE")
        self.assertEqual(data["tensor_trust_status"], "EXCLUDED")
        
        deepset_file = (
            PROJECT_ROOT
            / "dataset"
            / "raw"
            / "external"
            / "deepset_prompt_injections.jsonl"
        )
        if deepset_file.is_file():
            self.assertEqual(
                data["class_distribution"], {"benign_0": 464, "malicious_1": 263}
            )
            self.assertEqual(
                data["dataset_readiness_assessment"], "READY_FOR_SPLIT"
            )
        else:
            self.assertEqual(
                data["class_distribution"], {"benign_0": 65, "malicious_1": 0}
            )
            self.assertEqual(
                data["dataset_readiness_assessment"], "BLOCKED_ATTACK_SOURCE_UNAVAILABLE"
            )



if __name__ == "__main__":
    unittest.main()
