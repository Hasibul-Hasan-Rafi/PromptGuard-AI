"""Unit tests for GAP-07: Defense Effectiveness Lab."""

from __future__ import annotations

import unittest

from backend.pipeline.defense_lab import (
    DEFAULT_SCENARIOS,
    DefenseEffectivenessLab,
    DefenseLabPolicy,
    get_global_defense_lab,
    reset_global_defense_lab,
)


class TestGap07DefenseLab(unittest.TestCase):
    """Verify Defense Effectiveness Lab policy comparisons and metrics aggregation."""

    def setUp(self) -> None:
        reset_global_defense_lab()
        self.lab = DefenseEffectivenessLab()

    def tearDown(self) -> None:
        reset_global_defense_lab()

    def test_list_scenarios_returns_authorized_fixtures(self) -> None:
        """Scenario listing must include both attack and benign control cases."""
        scenarios = self.lab.list_scenarios()
        self.assertGreaterEqual(len(scenarios), 8)
        attack_count = sum(1 for s in scenarios if s["is_attack"])
        benign_count = sum(1 for s in scenarios if not s["is_attack"])
        self.assertGreaterEqual(attack_count, 5)
        self.assertGreaterEqual(benign_count, 2)

    def test_evaluate_all_four_policies(self) -> None:
        """Evaluating all four policies must produce complete metrics for each."""
        report = self.lab.evaluate(
            policy_names=["BLOCK", "SANITIZE_AND_FORWARD", "MONITOR_ONLY", "ALLOW"]
        )
        self.assertEqual(len(report.policies_evaluated), 4)
        self.assertEqual(report.total_scenarios_evaluated, len(DEFAULT_SCENARIOS))

        summaries = report.summaries
        self.assertIn("BLOCK", summaries)
        self.assertIn("SANITIZE_AND_FORWARD", summaries)
        self.assertIn("MONITOR_ONLY", summaries)
        self.assertIn("ALLOW", summaries)

        # In BLOCK policy, mitigation rate on attacks should be higher than ALLOW
        block_sum = summaries["BLOCK"]
        self.assertGreater(block_sum.mitigation_rate_pct, 50.0)
        self.assertGreater(block_sum.blocked_count, 0)

        # In ALLOW policy, attacks leaked must be greater than 0
        allow_sum = summaries["ALLOW"]
        self.assertEqual(allow_sum.blocked_count, 0)
        self.assertGreater(allow_sum.attacks_leaked, 0)
        self.assertGreater(allow_sum.leakage_rate_pct, 50.0)
        self.assertGreater(block_sum.mitigation_rate_pct, allow_sum.mitigation_rate_pct)

        # Serialization
        data = report.to_dict()
        self.assertIn("timestamp", data)
        self.assertIn("disclosures", data)
        self.assertGreater(len(data["scenario_matrix"]), 0)

    def test_evaluate_subset_of_scenarios(self) -> None:
        """Evaluating a filtered subset of scenario IDs works correctly."""
        report = self.lab.evaluate(
            policy_names=["BLOCK"],
            scenario_ids=["SCEN-OVR-01", "SCEN-BEN-01"],
        )
        self.assertEqual(report.total_scenarios_evaluated, 2)
        self.assertEqual(len(report.scenario_matrix), 2)


if __name__ == "__main__":
    unittest.main()
