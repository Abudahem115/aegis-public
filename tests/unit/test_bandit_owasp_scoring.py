"""The Bandit baseline is counted by the same rule AEGis is counted by.

These tests are about the counting, not about Bandit: a vulnerable sample with
an on-CWE issue is a true positive, a safe one is a false positive, severity
floors drop LOW issues, the generous scoring follows the declared test map, and
categories outside the six are never examined.
"""

import unittest
from typing import Any

from benchmark.baseline.bandit_owasp_scoring import score_bandit_owasp


def _issue(test_id: str, cwe: int, severity: str = "MEDIUM") -> dict[str, Any]:
    return {"test_id": test_id, "issue_cwe": {"id": cwe}, "issue_severity": severity}


class BanditOwaspScoringTests(unittest.TestCase):
    def setUp(self):
        self.expected = [
            ("T1", "weakrand", True, 330),
            ("T2", "weakrand", False, 330),
            ("T3", "codeinj", True, 94),
            ("T4", "cmdi", True, 78),
            ("T5", "hash", True, 328),
        ]
        self.issues = {
            "T1": [_issue("B311", 330, "LOW")],
            "T2": [_issue("B311", 330, "LOW")],
            "T3": [_issue("B307", 78)],
            "T5": [_issue("B324", 328, "HIGH")],
        }
        self.report = score_bandit_owasp(self.expected, self.issues)

    def test_out_of_scope_categories_are_not_examined(self):
        self.assertEqual(self.report["samples_examined"], 4)

    def test_primary_scoring_uses_bandits_own_cwe(self):
        total = self.report["bandit_cwe.all"]["total"]
        # T1 tp, T2 fp, T3 fn (eval is CWE-78 to Bandit, corpus says 94), T4 fn.
        self.assertEqual((total["tp"], total["fp"], total["fn"], total["tn"]), (1, 1, 2, 0))

    def test_generous_scoring_follows_the_declared_test_map(self):
        codeinj = self.report["category_tests.all"]["by_category"]["codeinj"]
        self.assertEqual(codeinj["tp"], 1)

    def test_severity_floor_drops_low_issues(self):
        weakrand = self.report["bandit_cwe.medium_and_above"]["by_category"]["weakrand"]
        self.assertEqual((weakrand["tp"], weakrand["fp"], weakrand["fn"], weakrand["tn"]), (0, 0, 1, 1))

    def test_undefined_precision_is_none_not_zero(self):
        cmdi = self.report["bandit_cwe.all"]["by_category"]["cmdi"]
        self.assertIsNone(cmdi["precision"])
        self.assertEqual(cmdi["recall"]["value"], 0.0)

    def test_safe_sample_noise_is_disclosed(self):
        self.assertEqual(self.report["safe_samples"], 1)
        self.assertEqual(self.report["safe_samples_with_any_bandit_issue"], 1)


if __name__ == "__main__":
    unittest.main()
