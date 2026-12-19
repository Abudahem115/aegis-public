"""The boundary probe must isolate one variable and never become evidence.

Its whole value is that a change in outcome names its own cause, which only
holds if each pair differs by exactly one property. And it must stay a
diagnostic: if a probe result ever reached an RQ metric it would be an
unadjudicated sample scored into a preregistered experiment.
"""

import unittest

from benchmark.boundary_probe.boundary_cases import BOUNDARY_CASES
from benchmark.boundary_probe.run_boundary_probe import run_boundary_probe


class BoundaryCaseDesignTests(unittest.TestCase):
    def test_the_four_cases_cross_the_two_variables(self) -> None:
        combinations = {
            (case.source_binding, case.call_boundary) for case in BOUNDARY_CASES
        }
        self.assertEqual(
            {
                ("module", "same_file"),
                ("module", "cross_file"),
                ("function", "same_file"),
                ("function", "cross_file"),
            },
            combinations,
            "the probe only isolates a cause if both variables are crossed",
        )

    def test_every_case_holds_the_same_vulnerability(self) -> None:
        for case in BOUNDARY_CASES:
            joined = "\n".join(content for _, content in case.files)
            with self.subTest(case=case.case_id):
                self.assertIn("input()", joined)
                self.assertIn("subprocess.run(command, shell=True)", joined)

    def test_case_ids_are_unique(self) -> None:
        ids = [case.case_id for case in BOUNDARY_CASES]
        self.assertEqual(len(ids), len(set(ids)))


class BoundaryProbeTests(unittest.TestCase):
    def test_a_regressed_control_is_reported_first(self) -> None:
        # If the one shape the frozen engine proves stops being proven, that
        # dominates any other result the probe produces.
        def broken(_: list[str]) -> int:
            return 6  # inconclusive everywhere

        result = run_boundary_probe(invoke_scan=broken)
        self.assertTrue(result["control_regressed"])
        self.assertIn("lost the one shape", result["reading"])

    def test_newly_proven_cases_are_named_but_not_claimed(self) -> None:
        def everything_detected(_: list[str]) -> int:
            return 1

        result = run_boundary_probe(invoke_scan=everything_detected)
        self.assertFalse(result["control_regressed"])
        self.assertIn("function-source-same-file", result["newly_proven"])
        self.assertIn("diagnostic, not", result["reading"])

    def test_the_result_declares_it_is_not_evidence(self) -> None:
        def unchanged(_: list[str]) -> int:
            return 6

        result = run_boundary_probe(invoke_scan=unchanged)
        self.assertIn("Not benchmark evidence", result["purpose"])
        self.assertIn("never scored", result["purpose"])


if __name__ == "__main__":
    unittest.main()
