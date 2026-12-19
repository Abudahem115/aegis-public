"""The limits of a design must be statable before it is executed.

The v1 pilot ran, was analysed and was reported before anyone noticed its
headline stratum could not answer its own question. Stratum composition is
knowable from the adjudicated labels alone, so these tests pin that it is
computed, and that a stratum with no in-scope sample is named rather than
quietly reported as a zero.
"""

import json
import unittest
from pathlib import Path
from typing import Any

from benchmark.estimability import estimability
from benchmark.project_estimability import project_estimability

_ROOT = Path(__file__).resolve().parents[2]
_REVIEW = _ROOT / "outputs/rq12-v2-review-20260903"
_MANIFEST = _ROOT / "docs/benchmarks/rq12-v2-manifest.json"


def _corpus() -> tuple[dict[str, Any], dict[str, Any]]:
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    samples = {s["sample_id"]: s for s in manifest["samples"]}
    key = {
        entry["review_id"]: entry["sample_id"]
        for entry in json.loads(
            (_REVIEW / "curator-key.DO-NOT-REVIEW.json").read_text(
                encoding="utf-8"
            )
        )["entries"]
    }
    state = json.loads(
        (_REVIEW / "terminal.review.json").read_text(encoding="utf-8")
    )
    adjudications = {
        key[row["review_id"]]: {
            "security_ground_truth": row["security_ground_truth"],
            "scope_status": row["scope_status"],
        }
        for row in state["rows"]
    }
    return samples, adjudications


class EstimabilityTests(unittest.TestCase):
    def test_an_empty_stratum_is_undefined_not_zero(self) -> None:
        verdict = estimability(vulnerable=0, safe=0)
        self.assertFalse(verdict.detection_estimable)
        self.assertFalse(verdict.false_positive_estimable)
        self.assertTrue(
            any("absence of measurement" in w for w in verdict.warnings)
        )

    def test_all_vulnerable_cannot_distinguish_precision(self) -> None:
        verdict = estimability(vulnerable=40, safe=0)
        self.assertTrue(verdict.detection_estimable)
        self.assertFalse(verdict.false_positive_estimable)
        self.assertTrue(
            any("cannot be distinguished from 1.0" in w for w in verdict.warnings)
        )

    def test_a_balanced_stratum_warns_about_nothing(self) -> None:
        self.assertEqual((), estimability(vulnerable=5, safe=5).warnings)


class ProjectionTests(unittest.TestCase):
    def test_a_partly_reviewed_corpus_is_refused(self) -> None:
        samples, adjudications = _corpus()
        adjudications.pop(sorted(adjudications)[0])
        with self.assertRaises(ValueError) as caught:
            project_estimability(samples, adjudications, ("dimension",))
        self.assertIn("no adjudication", str(caught.exception))

    def test_every_sample_is_counted_exactly_once_per_axis(self) -> None:
        samples, adjudications = _corpus()
        projection = project_estimability(
            samples, adjudications, ("dimension", "sink_placement")
        )
        for axis, strata in projection["axes"].items():
            with self.subTest(axis=axis):
                self.assertEqual(
                    len(samples),
                    sum(s["sample_count"] for s in strata.values()),
                )

    def test_the_binding_axis_is_named_as_unanswerable(self) -> None:
        # Every binding sample rebinds the sink through an alias or a
        # from-import, and the frozen rules name aliases as outside their
        # profile, so the reviewer placed all ten out of scope. The axis
        # therefore measures the declared boundary rather than the property it
        # was designed to vary, and must not report a detection number.
        samples, adjudications = _corpus()
        projection = project_estimability(samples, adjudications, ("dimension",))
        flagged = {item["stratum"] for item in projection["unanswerable_strata"]}
        self.assertIn("binding", flagged)
        summary = projection["axes"]["dimension"]["binding"]
        self.assertEqual(0, summary["in_scope_sample_count"])
        self.assertFalse(summary["detection_estimable"])

    def test_a_synthetic_boundary_only_stratum_is_flagged(self) -> None:
        samples = {
            "S1": {"axis": "probe"},
            "S2": {"axis": "probe"},
            "S3": {"axis": "modeled"},
        }
        adjudications = {
            "S1": {"scope_status": "out_of_scope", "security_ground_truth": "vulnerable"},
            "S2": {"scope_status": "out_of_scope", "security_ground_truth": "safe"},
            "S3": {"scope_status": "in_scope", "security_ground_truth": "vulnerable"},
        }
        projection = project_estimability(samples, adjudications, ("axis",))
        flagged = {item["stratum"] for item in projection["unanswerable_strata"]}
        self.assertEqual({"probe"}, flagged)
        self.assertEqual(
            0, projection["axes"]["axis"]["probe"]["in_scope_sample_count"]
        )

    def test_a_stratum_with_in_scope_samples_is_not_flagged(self) -> None:
        samples, adjudications = _corpus()
        projection = project_estimability(
            samples, adjudications, ("sink_placement",)
        )
        flagged = {item["stratum"] for item in projection["unanswerable_strata"]}
        self.assertNotIn("function_body", flagged)

    def test_the_projection_tracks_the_state_rather_than_a_fixed_answer(
        self,
    ) -> None:
        # module_scope still holds one in-scope sample in the recorded state;
        # the four pending corrections move it out. The projection must follow
        # the labels it is given, not a number written here.
        samples, adjudications = _corpus()
        before = project_estimability(
            samples, adjudications, ("sink_placement",)
        )["axes"]["sink_placement"]["module_scope"]["in_scope_sample_count"]
        for record in adjudications.values():
            record["scope_status"] = "out_of_scope"
        after = project_estimability(
            samples, adjudications, ("sink_placement",)
        )["axes"]["sink_placement"]["module_scope"]["in_scope_sample_count"]
        self.assertGreaterEqual(before, after)
        self.assertEqual(0, after)


if __name__ == "__main__":
    unittest.main()
