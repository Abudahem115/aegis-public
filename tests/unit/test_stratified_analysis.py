"""Stratified reporting must reproduce the frozen pilot and refuse to bluff.

The pilot's per-stratum table was published from a script that was never
committed, so its headline numbers could not be recomputed from this
repository at all. These tests recompute them.

They also pin the failure that made those numbers misleading: a stratum can
have a real denominator and still measure nothing, and a metric with no
denominator must read as undefined rather than as a measured zero.
"""

import json
import unittest
from pathlib import Path
from typing import Any

from benchmark.analyze import analyze
from benchmark.experiment_abort_error import ExperimentAbortError
from benchmark.load_adjudications import load_adjudications
from benchmark.observation import Observation
from benchmark.stratified_analysis import stratified_analysis

_ROOT = Path(__file__).resolve().parents[2]
_RESULTS = _ROOT / "docs/benchmarks/results"
_OBSERVATION_FILES = (
    "rq12-adversarial-observations.jsonl",
    "rq3-owasp-observations.jsonl",
)


def _load_observations() -> list[Observation]:
    observations: list[Observation] = []
    for name in _OBSERVATION_FILES:
        for line in (_RESULTS / name).read_text(encoding="utf-8").splitlines():
            if line.strip():
                observations.append(Observation(**json.loads(line)))
    return observations


def _frozen_analysis() -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(
        (_RESULTS / "pilot-analysis.json").read_text(encoding="utf-8")
    )
    analysis: dict[str, Any] = payload["analysis"]
    return analysis


def _pilot_strata() -> dict[str, dict[str, str]]:
    strata: dict[str, dict[str, str]] = {}
    synthetic = json.loads(
        (_ROOT / "docs/benchmarks/rq12-adversarial-manifest.json").read_text(
            encoding="utf-8"
        )
    )
    for sample in synthetic["samples"]:
        strata[sample["sample_id"]] = {
            "cwe": sample["cwe_id"].lower().replace("-", "_"),
            "origin": "synthetic",
            "synthetic_stratum": sample["stratum"],
        }
    external = json.loads(
        (
            _ROOT / "docs/benchmarks/rq3-owasp-out-of-scope-manifest.json"
        ).read_text(encoding="utf-8")
    )
    for sample in external["samples"]:
        strata[sample["sample_id"]] = {
            "cwe": sample["cwe_id"].lower().replace("-", "_"),
            "origin": "public_owasp",
        }
    return strata


class FrozenPilotReproductionTests(unittest.TestCase):
    """The committed code must now recompute what was published."""

    def test_aggregate_reproduces_the_frozen_pilot(self) -> None:
        recomputed = analyze(_load_observations(), load_adjudications(_ROOT))
        frozen: dict[str, Any] = _frozen_analysis()["all_samples"]
        for field in (
            "scored_sample_count",
            "attempted_run_count",
            "failed_run_count",
            "outcome_cells",
            "boundary_abstention_correct",
            "boundary_abstention_total",
            "end_to_end_f1",
        ):
            with self.subTest(field=field):
                self.assertEqual(frozen[field], recomputed[field])
        for name, expected in frozen["metrics"].items():
            with self.subTest(metric=name):
                actual = recomputed["metrics"][name]
                self.assertEqual(
                    expected, {key: actual[key] for key in expected}
                )

    def test_every_stratum_reproduces_the_frozen_pilot(self) -> None:
        result = stratified_analysis(
            _load_observations(), load_adjudications(_ROOT), _pilot_strata()
        )
        frozen = _frozen_analysis()
        pairs = [
            ("cwe", "cwe_78", "cwe_78"),
            ("cwe", "cwe_94", "cwe_94"),
            ("origin", "synthetic", "synthetic"),
            ("origin", "public_owasp", "public_owasp"),
        ]
        for stratum in (
            "vulnerable_intraprocedural",
            "vulnerable_interprocedural",
            "safe_no_flow",
            "safe_neutralized",
            "boundary_inconclusive",
        ):
            pairs.append(
                ("synthetic_stratum", stratum, f"synthetic_stratum::{stratum}")
            )
        for axis, value, key in pairs:
            actual: dict[str, Any] = result["axes"][axis][value]
            expected: dict[str, Any] = frozen[key]
            with self.subTest(stratum=key):
                self.assertEqual(
                    expected["scored_sample_count"],
                    actual["scored_sample_count"],
                )
                self.assertEqual(
                    expected["outcome_cells"], actual["outcome_cells"]
                )
                for name, metric in expected["metrics"].items():
                    self.assertEqual(
                        metric,
                        {k: actual["metrics"][name][k] for k in metric},
                        f"{key}/{name}",
                    )


class EstimabilityTests(unittest.TestCase):
    """A stratum must never present an absence of measurement as a zero."""

    def setUp(self) -> None:
        self.observations = _load_observations()
        self.adjudications = load_adjudications(_ROOT)

    def test_a_boundary_only_stratum_reports_undefined_not_zero(self) -> None:
        # Every out-of-scope sample lands in one stratum, which therefore has
        # no in-scope sample at all -- exactly the v1 intraprocedural shape.
        strata = {
            sample_id: {
                "scope": (
                    "boundary"
                    if record["scope_status"] == "out_of_scope"
                    else "modeled"
                )
            }
            for sample_id, record in self.adjudications.items()
        }
        result = stratified_analysis(
            self.observations, self.adjudications, strata
        )
        boundary = result["axes"]["scope"]["boundary"]
        self.assertEqual(0, boundary["in_scope_sample_count"])
        self.assertFalse(boundary["estimability"]["detection_estimable"])
        self.assertIsNone(boundary["metrics"]["detection_recall"]["value"])
        self.assertEqual(
            0, boundary["metrics"]["detection_recall"]["denominator"]
        )
        self.assertTrue(
            any(
                "absence of measurement" in warning
                for warning in boundary["estimability"]["warnings"]
            )
        )
        self.assertTrue(
            any(
                item["stratum"] == "boundary"
                for item in result["coverage_warnings"]
            )
        )

    def test_intervals_are_declared_marginal_not_simultaneous(self) -> None:
        result = stratified_analysis(
            self.observations, self.adjudications, _pilot_strata()
        )
        self.assertIn("not simultaneous", result["interval_interpretation"])

    def test_an_unplaced_sample_is_refused(self) -> None:
        strata = _pilot_strata()
        del strata[sorted(strata)[0]]
        with self.assertRaises(ValueError) as caught:
            stratified_analysis(self.observations, self.adjudications, strata)
        self.assertIn("no stratum assignment", str(caught.exception))

    def test_an_unadjudicated_corpus_aborts(self) -> None:
        adjudications = dict(self.adjudications)
        victim = sorted(adjudications)[0]
        adjudications[victim] = dict(adjudications[victim])
        adjudications[victim]["adjudication_status"] = "PENDING_HUMAN_REVIEW"
        with self.assertRaises(ExperimentAbortError):
            stratified_analysis(
                self.observations, adjudications, _pilot_strata()
            )


if __name__ == "__main__":
    unittest.main()
