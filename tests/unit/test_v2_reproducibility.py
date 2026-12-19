"""The published v2 numbers must be recomputable from the repository alone.

The v1 pilot's per-stratum table was published from a script that was never
committed. Nobody noticed until the numbers were being relied on, and by then
they could not be re-derived from source at all. That is the failure this
guards against for v2: if the committed observations, the frozen manifest and
the committed analysis code stop producing the published payload, the test
fails rather than the discrepancy waiting to be discovered.
"""

import hashlib
import json
import unittest
from pathlib import Path
from typing import Any

from benchmark.analyze_v2 import analyze_v2

_ROOT = Path(__file__).resolve().parents[2]
_RESULTS = _ROOT / "docs/benchmarks/results/rq12-v2-results.json"
_PREREGISTRATION = _ROOT / "docs/benchmarks/rq12-v2-preregistration.json"
_MANIFEST = _ROOT / "docs/benchmarks/rq12-v2-manifest.json"
_OBSERVATIONS = _ROOT / "docs/benchmarks/results/rq12-v2-observations.jsonl"


def _published() -> dict[str, Any]:
    payload: dict[str, Any] = json.loads(_RESULTS.read_text(encoding="utf-8"))
    return payload


class ReproducibilityTests(unittest.TestCase):
    def test_the_published_payload_is_recomputable(self) -> None:
        published = _published()
        recomputed = analyze_v2(_ROOT)
        self.assertEqual(
            published["result_payload_sha256"],
            recomputed["result_payload_sha256"],
            "the published v2 result can no longer be recomputed from the "
            "committed observations, manifest and analysis code",
        )

    def test_the_headline_numbers_match_field_by_field(self) -> None:
        # A payload hash catches any change; naming the claims that matter
        # makes a failure say which one moved.
        published = _published()["aggregate"]
        recomputed = analyze_v2(_ROOT)["aggregate"]
        self.assertEqual(
            published["outcome_cells"], recomputed["outcome_cells"]
        )
        for name in (
            "detection_recall",
            "precision",
            "false_assurance_rate",
            "abstention_rate",
            "tool_failure_rate",
        ):
            with self.subTest(metric=name):
                self.assertEqual(
                    published["metrics"][name], recomputed["metrics"][name]
                )

    def test_the_primary_claim_is_still_zero_of_seventy_one(self) -> None:
        # The single number the project defends. If this ever moves, it is
        # not a refactor.
        metric = _published()["aggregate"]["metrics"]["false_assurance_rate"]
        self.assertEqual(0, metric["numerator"])
        self.assertEqual(71, metric["denominator"])
        self.assertTrue(metric["one_sided_upper"])

    def test_the_qualification_to_that_claim_is_still_true(self) -> None:
        # Zero false assurance was structurally unavailable to violate: the
        # engine issued no confident clear on any in-scope sample.
        cells = _published()["aggregate"]["outcome_cells"]
        self.assertEqual(0, cells.get("TN", 0))
        self.assertEqual(0, cells.get("FP", 0))


class EvidenceChainTests(unittest.TestCase):
    def test_every_registered_document_still_matches_its_pin(self) -> None:
        # The registration's guarantee is byte-level over all five documents.
        # The shared preflight anchors three of them; a byte change to the
        # other two preserves parsed content and so slips past its
        # content-based checks. This closes that at the suite level, and the
        # gap is reported to Codex for the preflight.
        record = json.loads(_PREREGISTRATION.read_text(encoding="utf-8"))
        documents = record["documents"]
        self.assertEqual(
            5, len(documents), "the registration should pin five documents"
        )
        for relative, pinned in sorted(documents.items()):
            with self.subTest(document=relative):
                payload = (_ROOT / relative).read_bytes()
                self.assertEqual(
                    pinned["bytes"],
                    len(payload),
                    f"{relative} is no longer the size the registration names",
                )
                self.assertEqual(
                    pinned["sha256"],
                    hashlib.sha256(payload).hexdigest(),
                    f"{relative} no longer matches the closed registration",
                )

    def test_the_results_name_the_observations_they_came_from(self) -> None:
        published = _published()
        self.assertEqual(
            published["identity"]["observations_sha256"],
            hashlib.sha256(_OBSERVATIONS.read_bytes()).hexdigest(),
        )

    def test_every_observation_records_the_signed_engine(self) -> None:
        expected = _published()["identity"]["engine"]["image_id"]
        seen: set[str] = set()
        for line in _OBSERVATIONS.read_text(encoding="utf-8").splitlines():
            if line.strip():
                seen.add(json.loads(line)["image_id"])
        self.assertEqual(
            {expected},
            seen,
            "an observation was produced by an engine other than the one the "
            "registration names",
        )

    def test_the_run_is_complete_and_no_larger(self) -> None:
        record = json.loads(_PREREGISTRATION.read_text(encoding="utf-8"))
        lines = [
            line
            for line in _OBSERVATIONS.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual(
            record["corpus"]["planned_execution_count"], len(lines)
        )


if __name__ == "__main__":
    unittest.main()
