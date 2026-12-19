"""The author-constructed evaluation set, and the label it must carry.

Four of the ten families have no category in the adjudicated corpus, so their
cases are written by the same person who wrote the rules. That is weaker
evidence than an external adjudication, and the only thing that keeps it
honest is that every record says which kind it is. These tests hold that
label in place and check the counting, not any particular rule.
"""

import unittest

from benchmark.unmeasured import measure_authored_family_detection


class AuthoredFamilyDetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._result = measure_authored_family_detection()

    def test_every_record_declares_its_ground_truth_is_author_constructed(
        self,
    ) -> None:
        self.assertEqual("author_constructed", self._result["ground_truth"])
        self.assertEqual("development_diagnostic", self._result["evidence_class"])
        for case in self._result["cases"]:
            self.assertEqual("author_constructed", case["ground_truth"])
            self.assertEqual("development_diagnostic", case["evidence_class"])

    def test_the_set_contains_both_labels_for_every_family(self) -> None:
        """A set with no safe cases measures nothing worth reporting."""

        for cwe, matrix in self._result["by_cwe"].items():
            with self.subTest(cwe=cwe):
                self.assertGreater(matrix["expected_vulnerable"], 0)
                self.assertGreater(matrix["expected_safe"], 0)

    def test_detection_is_counted_for_the_family_the_case_declares(self) -> None:
        for case in self._result["cases"]:
            if case["reported_for_family"]:
                with self.subTest(case=case["case_id"]):
                    self.assertTrue(case["reported_rule_ids"])

    def test_no_authored_safe_case_is_reported(self) -> None:
        """The same constraint the adjudicated corpus is held to."""

        reported = [
            case["case_id"]
            for case in self._result["cases"]
            if not case["expected_vulnerable"] and case["reported_for_family"]
        ]
        self.assertEqual([], reported)


if __name__ == "__main__":
    unittest.main()
