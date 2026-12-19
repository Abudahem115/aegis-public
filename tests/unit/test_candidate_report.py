"""RQ1 must dominate the combined verdict, whatever else a candidate gained.

One verifier mechanism gates both detection and repair certification, so a
candidate is read on both at once. The risk that creates is a candidate that
buys progress on one axis with a regression on the claim the project defends,
and a combined report is exactly where that could be quietly averaged away.
"""

import unittest
from typing import Any

from benchmark.candidate_report import (
    NO_CHANGE,
    PROGRESS,
    REGRESSION,
    candidate_report,
)


def _detection(
    *, verdict: str = "IMPROVEMENT", primary_claim_held: bool = True
) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "primary_claim_held": primary_claim_held,
        "rationale": "recall rose by +10.00 points with no new false assurance.",
        "deltas": {"detection_recall": 0.1, "false_assurance_count": 0},
    }


def _boundary(
    *, control_regressed: bool = False, newly_proven: list[str] | None = None
) -> dict[str, Any]:
    return {
        "control_regressed": control_regressed,
        "newly_proven": newly_proven if newly_proven is not None else [],
    }


def _repair(combined: int = 2, scored: int = 2) -> dict[str, Any]:
    def axis(passed: int) -> dict[str, Any]:
        return {"passed": passed, "denominator": scored, "rate": None}

    return {
        "scored_proposals": scored,
        "zero_proposal_samples": 0,
        "axes": {
            "static_security": axis(combined),
            "dynamic_security": axis(scored),
            "security": axis(combined),
            "functional": axis(scored),
            "integration": axis(scored),
            "combined": axis(combined),
        },
    }


class CandidateReportTests(unittest.TestCase):
    def test_a_broken_primary_claim_dominates_every_gain(self) -> None:
        # The case this report exists to get right: real progress on detection
        # and repair, alongside one new false assurance.
        report = candidate_report(
            detection=_detection(primary_claim_held=False),
            boundary=_boundary(newly_proven=["function-source-cross-file"]),
            repair=_repair(),
        )
        self.assertEqual(REGRESSION, report["verdict"])
        self.assertIn("RQ1 broke", report["blocking"][0])
        self.assertIn("Do not promote", report["reading"])

    def test_a_regressed_control_blocks_even_with_new_shapes(self) -> None:
        report = candidate_report(
            detection=_detection(),
            boundary=_boundary(
                control_regressed=True,
                newly_proven=["function-source-same-file"],
            ),
        )
        self.assertEqual(REGRESSION, report["verdict"])
        self.assertTrue(
            any("control regressed" in item for item in report["blocking"])
        )

    def test_progress_requires_something_to_have_moved(self) -> None:
        report = candidate_report(
            detection=_detection(verdict=NO_CHANGE),
            boundary=_boundary(),
        )
        self.assertEqual(NO_CHANGE, report["verdict"])
        self.assertIn("neutral result, not a failure", report["reading"])

    def test_a_moved_boundary_alone_is_progress(self) -> None:
        report = candidate_report(
            detection=_detection(verdict=NO_CHANGE),
            boundary=_boundary(newly_proven=["function-source-cross-file"]),
        )
        self.assertEqual(PROGRESS, report["verdict"])
        self.assertIn("function-source-cross-file", report["reading"])

    def test_repair_is_optional(self) -> None:
        report = candidate_report(
            detection=_detection(), boundary=_boundary()
        )
        self.assertIsNone(report["repair"])
        self.assertEqual(PROGRESS, report["verdict"])

    def test_repair_progress_is_reported_conjunctively(self) -> None:
        report = candidate_report(
            detection=_detection(verdict=NO_CHANGE),
            boundary=_boundary(),
            repair=_repair(combined=2, scored=2),
        )
        self.assertEqual(PROGRESS, report["verdict"])
        self.assertIn("conjunctive", report["repair"]["note"])
        self.assertEqual(2, report["repair"]["combined_passed"])

    def test_a_security_only_repair_is_not_counted_as_progress(self) -> None:
        # Zero combined passes means no repair succeeded on all four axes,
        # however well it did on security alone.
        report = candidate_report(
            detection=_detection(verdict=NO_CHANGE),
            boundary=_boundary(),
            repair=_repair(combined=0, scored=2),
        )
        self.assertEqual(NO_CHANGE, report["verdict"])

    def test_the_caveats_survive_into_every_report(self) -> None:
        report = candidate_report(
            detection=_detection(), boundary=_boundary()
        )
        joined = " ".join(report["caveats"])
        self.assertIn("never evidence", joined)
        self.assertIn("not a hypothesis test", joined)
        self.assertIn("not evidence of general function preservation", joined)



class CertificationTests(unittest.TestCase):
    """Recovering detection without certification must be visible as half a fix."""

    def _with_certification(
        self, baseline_tn: int, candidate_tn: int
    ) -> dict[str, Any]:
        detection = _detection(verdict=NO_CHANGE)
        detection["certification"] = {
            "baseline_true_negatives": baseline_tn,
            "candidate_true_negatives": candidate_tn,
            "certifies_safety": candidate_tn > 0,
            "note": "a true negative is a confident clear on an in-scope safe sample",
        }
        return detection

    def test_newly_certifying_safety_counts_as_progress(self) -> None:
        report = candidate_report(
            detection=self._with_certification(0, 9),
            boundary=_boundary(),
        )
        self.assertEqual(PROGRESS, report["verdict"])
        self.assertTrue(
            any("certification" in item for item in report["moved"])
        )

    def test_recall_without_certification_does_not_claim_certification(
        self,
    ) -> None:
        detection = self._with_certification(0, 0)
        detection["verdict"] = "IMPROVEMENT"
        report = candidate_report(detection=detection, boundary=_boundary())
        self.assertEqual(PROGRESS, report["verdict"])
        self.assertFalse(
            any("certification" in item for item in report["moved"])
        )
        self.assertFalse(report["certification"]["certifies_safety"])

    def test_the_half_fix_caveat_is_always_present(self) -> None:
        report = candidate_report(
            detection=self._with_certification(0, 0), boundary=_boundary()
        )
        self.assertTrue(
            any("half the fix" in caveat for caveat in report["caveats"])
        )

if __name__ == "__main__":
    unittest.main()
