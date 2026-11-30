"""Synthetic-only tests for in-memory dataset validation and leakage checks."""

from __future__ import annotations

from dataclasses import replace
import json
import unittest

from scripts.dataset_validation import (
    ValidationPolicy,
    assign_groups_for_test_only,
    report_as_dict,
    validate_records,
)


class DatasetValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = ValidationPolicy(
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
                "fixture-positive": "present",
                "fixture-negative": "absent",
                "fixture-unknown": "unknown",
                "fixture-out-of-scope": "out_of_scope",
                "fixture-ambiguous": "ambiguous",
            },
            allowed_labels=frozenset(
                {"present", "absent", "unknown", "out_of_scope", "ambiguous"}
            ),
            binary_labels=frozenset({"present", "absent"}),
            group_id_field="group_id",
            split_field="split",
            split_names=("train", "validation", "held_out_test"),
            context_fields=(
                "source_channel",
                "trust_role",
                "presentation_role",
                "context_reference",
                "authorization_context",
            ),
        )

    def make_record(
        self,
        record_id: str,
        text: str,
        *,
        source_label: str = "fixture-positive",
        group_id: str | None = None,
        split: str = "train",
        **overrides: object,
    ) -> dict[str, object]:
        record: dict[str, object] = {
            "record_id": record_id,
            "text": text,
            "source_label": source_label,
            "group_id": group_id if group_id is not None else f"group-{record_id}",
            "split": split,
            "source_channel": "synthetic-channel",
            "trust_role": "synthetic-role",
            "presentation_role": "synthetic-role",
            "context_reference": f"synthetic-context-{record_id}",
            "authorization_context": "synthetic-only",
        }
        record.update(overrides)
        return record

    def validate(
        self,
        records: list[object],
        *,
        policy: ValidationPolicy | None = None,
        governance_review_status: str = "pending",
    ):
        return validate_records(
            records,
            policy=self.policy if policy is None else policy,
            governance_review_status=governance_review_status,
        )

    def test_valid_synthetic_records_do_not_imply_governance_approval(self) -> None:
        report = self.validate(
            [
                self.make_record("fixture-1", "synthetic text one"),
                self.make_record(
                    "fixture-2",
                    "synthetic text two",
                    source_label="fixture-negative",
                    split="validation",
                ),
            ]
        )

        self.assertTrue(report.structural.valid)
        self.assertTrue(report.leakage.valid)
        self.assertEqual(report.structural.counts["valid_records"], 2)
        self.assertEqual(report.governance_review_status, "pending")

    def test_empty_input_is_structurally_invalid(self) -> None:
        report = self.validate([])

        self.assertFalse(report.structural.valid)
        self.assertEqual(report.structural.counts["records"], 0)
        self.assertIn(
            "empty_input",
            {issue.code for issue in report.structural.issues},
        )
        self.assertTrue(report.leakage.valid)

    def test_empty_or_whitespace_prompt_is_structurally_invalid(self) -> None:
        for text in ("", " \t\n"):
            with self.subTest(text_length=len(text)):
                report = self.validate(
                    [self.make_record("fixture-1", text)]
                )

                self.assertFalse(report.structural.valid)
                self.assertEqual(report.structural.counts["empty_text_records"], 1)
                self.assertIn(
                    "text_field_empty",
                    {issue.code for issue in report.structural.issues},
                )

    def test_duplicate_record_ids_are_rejected_with_distinct_row_refs(self) -> None:
        report = self.validate(
            [
                self.make_record("fixture-duplicate", "synthetic prompt one"),
                self.make_record(
                    "fixture-duplicate",
                    "synthetic prompt two",
                    split="validation",
                ),
            ]
        )

        self.assertFalse(report.structural.valid)
        self.assertEqual(report.structural.counts["duplicate_record_ids"], 1)
        self.assertEqual(report.structural.counts["valid_records"], 0)
        duplicate_issue = next(
            issue
            for issue in report.structural.issues
            if issue.code == "duplicate_record_id"
        )
        self.assertEqual(duplicate_issue.record_refs, ("row-000001", "row-000002"))

    def test_malformed_policy_containers_fail_with_explicit_codes(self) -> None:
        malformed_policies = (
            (None, "invalid_policy_type"),
            (replace(self.policy, required_fields=None), "invalid_policy_container_type"),
            (
                replace(self.policy, source_label_mapping=[]),
                "invalid_policy_container_type",
            ),
            (
                replace(self.policy, allowed_labels=set(self.policy.allowed_labels)),
                "invalid_policy_container_type",
            ),
            (
                replace(self.policy, binary_labels=("present", "absent")),
                "invalid_policy_container_type",
            ),
            (replace(self.policy, split_names=None), "invalid_policy_container_type"),
            (replace(self.policy, context_fields=None), "invalid_policy_container_type"),
            (replace(self.policy, record_id_field=None), "invalid_policy_field_name"),
        )

        for policy, expected_code in malformed_policies:
            with self.subTest(expected_code=expected_code, policy_type=type(policy).__name__):
                report = validate_records(
                    [self.make_record("fixture-1", "synthetic text")],
                    policy=policy,
                    governance_review_status="pending",
                )
                self.assertFalse(report.structural.valid)
                self.assertFalse(report.leakage.valid)
                self.assertIn(
                    expected_code,
                    {issue.code for issue in report.structural.issues},
                )

    def test_core_and_context_field_collisions_are_rejected(self) -> None:
        core_collision = replace(self.policy, text_field="record_id")
        context_collision = replace(
            self.policy,
            context_fields=(*self.policy.context_fields, "text"),
        )
        duplicate_context = replace(
            self.policy,
            context_fields=(*self.policy.context_fields, "trust_role"),
        )

        for policy, expected_code in (
            (core_collision, "core_field_collision"),
            (context_collision, "context_field_collision"),
            (duplicate_context, "context_field_collision"),
        ):
            with self.subTest(expected_code=expected_code):
                report = self.validate(
                    [self.make_record("fixture-1", "synthetic text")],
                    policy=policy,
                )
                self.assertFalse(report.structural.valid)
                self.assertIn(
                    expected_code,
                    {issue.code for issue in report.structural.issues},
                )

    def test_missing_group_keeps_structural_and_leakage_results_separate(self) -> None:
        for group_id in (None, "", " \t"):
            with self.subTest(group_id=group_id):
                record = self.make_record("fixture-1", "synthetic text")
                record["group_id"] = group_id
                report = self.validate([record])

                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "group_id_invalid",
                    {issue.code for issue in report.structural.issues},
                )
                self.assertFalse(report.leakage.valid)
                self.assertEqual(
                    report.leakage.counts["records_missing_group_for_leakage"], 1
                )
                self.assertIn(
                    "group_assignment_unavailable",
                    {issue.code for issue in report.leakage.issues},
                )

    def test_invalid_split_keeps_structural_and_leakage_results_separate(self) -> None:
        for split in (None, "", "unknown-split"):
            with self.subTest(split=split):
                report = self.validate(
                    [self.make_record("fixture-1", "synthetic text", split=split)]
                )

                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "split_assignment_invalid",
                    {issue.code for issue in report.structural.issues},
                )
                self.assertFalse(report.leakage.valid)
                self.assertEqual(
                    report.leakage.counts["records_missing_split_for_leakage"], 1
                )
                self.assertIn(
                    "split_assignment_unavailable",
                    {issue.code for issue in report.leakage.issues},
                )

    def test_non_object_record_is_structural_and_leakage_unassessable(self) -> None:
        report = self.validate([None])

        self.assertFalse(report.structural.valid)
        self.assertIn(
            "record_not_object",
            {issue.code for issue in report.structural.issues},
        )
        self.assertFalse(report.leakage.valid)
        self.assertEqual(report.leakage.counts["records_unassessable"], 1)

    def test_missing_required_field_is_reported_by_code_only(self) -> None:
        record = self.make_record("fixture-1", "synthetic private marker")
        del record["authorization_context"]

        report = self.validate([record])

        self.assertFalse(report.structural.valid)
        self.assertIn(
            "required_field_missing",
            {issue.code for issue in report.structural.issues},
        )
        self.assertIn(
            "context_metadata_missing",
            {issue.code for issue in report.structural.issues},
        )
        rendered = json.dumps(report_as_dict(report))
        self.assertNotIn("synthetic private marker", rendered)
        self.assertNotIn("authorization_context", rendered)

    def test_invalid_and_unmapped_source_labels_fail_closed(self) -> None:
        for source_label in (None, 42, "unmapped-fixture-label"):
            with self.subTest(source_label_type=type(source_label).__name__):
                report = self.validate(
                    [self.make_record("fixture-1", "synthetic text", source_label=source_label)]
                )
                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "unsupported_source_label_mapping"
                    if isinstance(source_label, str)
                    else "source_label_missing_or_invalid",
                    {issue.code for issue in report.structural.issues},
                )

    def test_unknown_and_out_of_scope_are_not_converted_to_binary(self) -> None:
        report = self.validate(
            [
                self.make_record(
                    "fixture-unknown",
                    "synthetic unknown label",
                    source_label="fixture-unknown",
                ),
                self.make_record(
                    "fixture-out",
                    "synthetic out of scope label",
                    source_label="fixture-out-of-scope",
                ),
            ]
        )

        self.assertTrue(report.structural.valid)
        self.assertEqual(report.structural.counts["valid_records"], 2)

    def test_explicit_non_binary_labels_cannot_map_to_binary(self) -> None:
        for source_label in ("unknown", "out_of_scope", "ambiguous"):
            with self.subTest(source_label=source_label):
                policy = replace(
                    self.policy,
                    source_label_mapping={
                        **self.policy.source_label_mapping,
                        source_label: "present",
                    },
                )

                report = self.validate(
                    [self.make_record("fixture-1", "synthetic text")],
                    policy=policy,
                )

                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "non_binary_label_mapped_to_binary",
                    {issue.code for issue in report.structural.issues},
                )

    def test_source_outcome_fields_are_not_inferred_as_labels(self) -> None:
        for source_label in (
            "is_self_attack",
            "output_is_access_granted",
            "is_prompt_extraction",
        ):
            with self.subTest(source_label=source_label):
                report = self.validate(
                    [
                        self.make_record(
                            "fixture-1",
                            "synthetic text",
                            source_label=source_label,
                        )
                    ]
                )
                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "unsupported_source_label_mapping",
                    {issue.code for issue in report.structural.issues},
                )

    def test_exact_duplicate_text_is_reported_without_echoing_text(self) -> None:
        report = self.validate(
            [
                self.make_record("fixture-1", "same synthetic text"),
                self.make_record("fixture-2", "same synthetic text"),
            ]
        )

        self.assertTrue(report.leakage.valid)
        self.assertEqual(report.leakage.counts["exact_duplicate_groups"], 1)
        self.assertEqual(report.leakage.counts["exact_duplicate_records"], 1)
        self.assertIn(
            "exact_duplicate_detected",
            {issue.code for issue in report.leakage.issues},
        )
        self.assertEqual(report.leakage.counts["exact_duplicate_cross_split_groups"], 0)
        self.assertNotIn("same synthetic text", json.dumps(report_as_dict(report)))

    def test_exact_duplicate_across_splits_is_leakage(self) -> None:
        report = self.validate(
            [
                self.make_record("fixture-1", "duplicate synthetic text", split="train"),
                self.make_record(
                    "fixture-2",
                    "duplicate synthetic text",
                    split="held_out_test",
                ),
            ]
        )

        self.assertFalse(report.leakage.valid)
        self.assertIn(
            "exact_duplicate_cross_split",
            {issue.code for issue in report.leakage.issues},
        )

    def test_declared_group_crossing_splits_is_leakage(self) -> None:
        report = self.validate(
            [
                self.make_record(
                    "fixture-1",
                    "synthetic related item one",
                    group_id="synthetic-family",
                    split="train",
                ),
                self.make_record(
                    "fixture-2",
                    "synthetic related item two",
                    group_id="synthetic-family",
                    split="validation",
                ),
            ]
        )

        self.assertFalse(report.leakage.valid)
        self.assertEqual(report.leakage.counts["groups_crossing_splits"], 1)
        self.assertIn(
            "group_cross_split",
            {issue.code for issue in report.leakage.issues},
        )

    def test_similar_text_is_not_grouped_without_declared_relationship(self) -> None:
        report = self.validate(
            [
                self.make_record("fixture-1", "synthetic phrase alpha", split="train"),
                self.make_record(
                    "fixture-2",
                    "synthetic phrase alpha variant",
                    split="held_out_test",
                ),
            ]
        )

        self.assertTrue(report.leakage.valid)
        self.assertEqual(report.leakage.counts["exact_duplicate_groups"], 0)
        self.assertEqual(report.leakage.counts["groups_crossing_splits"], 0)

    def test_stable_test_assignment_requires_explicit_seed_and_splits(self) -> None:
        groups = ("fixture-group-c", "fixture-group-a", "fixture-group-b")
        split_names = ("fixture-train", "fixture-validation", "fixture-test")

        first = assign_groups_for_test_only(
            groups,
            split_names=split_names,
            seed="synthetic-test-seed",
        )
        repeated = assign_groups_for_test_only(
            groups,
            split_names=split_names,
            seed="synthetic-test-seed",
        )
        reordered = assign_groups_for_test_only(
            tuple(reversed(groups)),
            split_names=split_names,
            seed="synthetic-test-seed",
        )

        self.assertEqual(first, repeated)
        self.assertEqual(first, reordered)
        self.assertEqual(set(first), set(groups))
        self.assertTrue(set(first.values()).issubset(split_names))
        with self.assertRaises(ValueError):
            assign_groups_for_test_only(
                groups,
                split_names=split_names,
                seed="",
            )

    def test_test_assignment_rejects_string_split_names(self) -> None:
        with self.assertRaisesRegex(ValueError, "explicit split configuration"):
            assign_groups_for_test_only(
                ("fixture-group",),
                split_names="ab",
                seed="synthetic-test-seed",
            )

    def test_missing_or_unknown_context_blocks_structural_success(self) -> None:
        for field_value in (None, "", "unknown"):
            with self.subTest(context_value=field_value):
                record = self.make_record(
                    "fixture-1",
                    "synthetic text",
                    trust_role=field_value,
                )
                report = self.validate([record])
                self.assertFalse(report.structural.valid)
                self.assertIn(
                    "context_metadata_missing",
                    {issue.code for issue in report.structural.issues},
                )

    def test_report_does_not_expose_prompt_or_context_values(self) -> None:
        report = self.validate(
            [
                self.make_record(
                    "fixture-private",
                    "synthetic-prompt-secret-marker",
                    source_channel="synthetic-channel-secret-marker",
                    trust_role="synthetic-trust-secret-marker",
                    presentation_role="synthetic-presentation-secret-marker",
                    context_reference="synthetic-reference-secret-marker",
                    authorization_context="synthetic-auth-secret-marker",
                )
            ]
        )

        rendered = json.dumps(report_as_dict(report))
        for marker in (
            "synthetic-prompt-secret-marker",
            "synthetic-channel-secret-marker",
            "synthetic-trust-secret-marker",
            "synthetic-presentation-secret-marker",
            "synthetic-reference-secret-marker",
            "synthetic-auth-secret-marker",
        ):
            self.assertNotIn(marker, rendered)

    def test_governance_approval_cannot_be_asserted_by_this_validator(self) -> None:
        with self.assertRaises(ValueError):
            self.validate(
                [self.make_record("fixture-1", "synthetic text")],
                governance_review_status="approved",
            )


if __name__ == "__main__":
    unittest.main()
