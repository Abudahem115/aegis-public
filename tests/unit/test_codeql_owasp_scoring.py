"""The CodeQL baseline is counted by the same rule AEGis and Bandit are counted by.

These tests are about the counting, not about CodeQL: a CWE tag equal to the
corpus CWE is a true positive, a child CWE counts only in the generous family
scoring, the level floor drops warnings, and out-of-scope categories are never
examined.
"""

import unittest
from typing import Any

from benchmark.baseline.codeql_owasp_scoring import score_codeql_owasp


def _result(rule_id: str, cwes: tuple[str, ...], level: str = "error") -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "level": level,
        "tags": ["security", *(f"external/cwe/cwe-{cwe}" for cwe in cwes)],
    }


class CodeqlOwaspScoringTests(unittest.TestCase):
    def setUp(self):
        self.expected = [
            ("T1", "pathtraver", True, 22),
            ("T2", "pathtraver", False, 22),
            ("T3", "pathtraver", True, 22),
            ("T4", "xss", True, 79),
            ("T5", "hash", True, 328),
        ]
        self.results = {
            "T1": [_result("py/path-injection", ("022", "023", "036"))],
            "T2": [_result("py/path-injection", ("022",), "warning")],
            "T3": [_result("py/other", ("036",))],
            "T5": [_result("py/weak-hash", ("328",))],
        }
        self.report = score_codeql_owasp(self.expected, self.results)

    def test_out_of_scope_categories_are_not_examined(self):
        self.assertEqual(self.report["samples_examined"], 4)

    def test_primary_scoring_needs_the_exact_cwe_with_leading_zeros_ignored(self):
        total = self.report["codeql_cwe.all"]["total"]
        # T1 tp, T2 fp, T3 fn (only a child CWE), T4 fn.
        self.assertEqual((total["tp"], total["fp"], total["fn"], total["tn"]), (1, 1, 2, 0))

    def test_family_scoring_credits_a_declared_child_cwe(self):
        pathtraver = self.report["cwe_family.all"]["by_category"]["pathtraver"]
        self.assertEqual((pathtraver["tp"], pathtraver["fp"]), (2, 1))

    def test_level_floor_drops_warnings(self):
        pathtraver = self.report["codeql_cwe.error_only"]["by_category"]["pathtraver"]
        self.assertEqual((pathtraver["tp"], pathtraver["fp"], pathtraver["fn"], pathtraver["tn"]), (1, 0, 1, 1))

    def test_safe_sample_noise_is_disclosed(self):
        self.assertEqual(self.report["safe_samples"], 1)
        self.assertEqual(self.report["safe_samples_with_any_codeql_result"], 1)


if __name__ == "__main__":
    unittest.main()
