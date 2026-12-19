"""A candidate must not be able to buy recall with a false assurance.

RQ1 is the claim the project defends. If the comparison ever lets a candidate
that returns a confident "no findings" on a vulnerable sample be called an
improvement because it found more elsewhere, then the primary claim is
negotiable, and every number built on it is worth less.
"""

import copy
import json
import unittest
from pathlib import Path
from typing import Any

from benchmark.compare_to_baseline import (
    IMPROVEMENT,
    NO_CHANGE,
    REGRESSION,
    ComparisonRefused,
    compare_to_baseline,
)

_ROOT = Path(__file__).resolve().parents[2]
_BASELINE = _ROOT / "docs/benchmarks/results/rq12-v2-results.json"


def _candidate(**changes: Any) -> dict[str, Any]:
    """Return a copy of the baseline posing as a candidate run."""

    payload = json.loads(_BASELINE.read_text(encoding="utf-8"))
    payload = copy.deepcopy(payload)
    # A candidate is by definition a different engine build.
    payload["identity"]["engine"]["content_sha256"] = "c" * 64
    metrics = payload["aggregate"]["metrics"]
    if "recall_numerator" in changes:
        metric = metrics["detection_recall"]
        metric["numerator"] = changes["recall_numerator"]
        metric["value"] = metric["numerator"] / metric["denominator"]
    if "false_assurance_numerator" in changes:
        metric = metrics["false_assurance_rate"]
        metric["numerator"] = changes["false_assurance_numerator"]
        metric["value"] = metric["numerator"] / metric["denominator"]
    return payload


class ComparisonTests(unittest.TestCase):
    def test_more_recall_with_no_new_false_assurance_is_an_improvement(
        self,
    ) -> None:
        verdict = compare_to_baseline(_ROOT, _candidate(recall_numerator=40))
        self.assertEqual(IMPROVEMENT, verdict["verdict"])
        self.assertTrue(verdict["primary_claim_held"])
        self.assertGreater(verdict["deltas"]["detection_recall"], 0)

    def test_recall_cannot_buy_a_false_assurance(self) -> None:
        # The case the rule exists for: a large recall gain alongside one
        # confident wrong answer on a vulnerable sample.
        verdict = compare_to_baseline(
            _ROOT,
            _candidate(recall_numerator=65, false_assurance_numerator=1),
        )
        self.assertEqual(REGRESSION, verdict["verdict"])
        self.assertFalse(verdict["primary_claim_held"])
        self.assertIn("RQ1 is the primary claim", verdict["rationale"])
        self.assertEqual(1, verdict["deltas"]["false_assurance_count"])

    def test_lost_recall_is_a_regression(self) -> None:
        verdict = compare_to_baseline(_ROOT, _candidate(recall_numerator=10))
        self.assertEqual(REGRESSION, verdict["verdict"])
        self.assertTrue(verdict["primary_claim_held"])

    def test_an_identical_run_reports_no_change(self) -> None:
        verdict = compare_to_baseline(_ROOT, _candidate())
        self.assertEqual(NO_CHANGE, verdict["verdict"])

    def test_an_unchanged_engine_is_refused(self) -> None:
        payload = json.loads(_BASELINE.read_text(encoding="utf-8"))
        with self.assertRaises(ComparisonRefused) as caught:
            compare_to_baseline(_ROOT, payload)
        self.assertIn("same engine content hash", str(caught.exception))

    def test_a_different_corpus_is_refused(self) -> None:
        payload = _candidate()
        payload["identity"]["manifest_sha256"] = "0" * 64
        with self.assertRaises(ComparisonRefused) as caught:
            compare_to_baseline(_ROOT, payload)
        self.assertIn("not measured on the frozen corpus", str(caught.exception))

    def test_a_moved_exclusion_set_is_refused(self) -> None:
        # Shrinking the scored set would let a candidate drop the samples it
        # fails and call the result an improvement.
        payload = _candidate()
        payload["corpus"]["scored_sample_count"] -= 5
        with self.assertRaises(ComparisonRefused) as caught:
            compare_to_baseline(_ROOT, payload)
        self.assertIn("must not move between runs", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
