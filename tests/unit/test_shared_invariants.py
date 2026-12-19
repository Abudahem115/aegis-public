"""The shared preflight must actually fail when an invariant is broken.

Two agents rely on this check to know they have not moved each other's
ground. A guard that cannot fail is worse than no guard, because it is
trusted.
"""

import json
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.audit.shared_invariants import (
    HARNESS_DRIFT_PATH,
    PIN_PATH,
    run_all,
)

_ROOT = Path(__file__).resolve().parents[2]


class SharedInvariantTests(unittest.TestCase):
    def test_every_invariant_holds_right_now(self) -> None:
        for name, problems in run_all(_ROOT).items():
            with self.subTest(invariant=name):
                self.assertEqual([], problems)

    def test_a_moved_engine_is_detected(self) -> None:
        pin = json.loads((_ROOT / PIN_PATH).read_text(encoding="utf-8"))
        pin["engine"]["content_sha256"] = "0" * 64
        self.assertTrue(self._problems_with_pin(pin)["engine frozen"])

    def test_a_modified_scored_result_is_detected(self) -> None:
        pin = json.loads((_ROOT / PIN_PATH).read_text(encoding="utf-8"))
        first = sorted(pin["scored_results"])[0]
        pin["scored_results"][first] = "0" * 64
        self.assertTrue(self._problems_with_pin(pin)["scored results immutable"])

    def test_undeclared_harness_drift_is_detected(self) -> None:
        # Drop the declaration while the files stay drifted: a hash-linked
        # module that no longer matches the frozen record must be reported.
        document = self._drift_document()
        self.assertTrue(document["declared"], "expected at least one declared drift")
        document["declared"] = []
        problems = self._problems_with_drift(document)["harness drift declared"]
        self.assertTrue(
            any("undeclared harness drift" in problem for problem in problems),
            problems,
        )

    def test_a_stale_declaration_is_detected(self) -> None:
        # The file moved again after it was declared, so the recorded hash no
        # longer describes what is on disk.
        document = self._drift_document()
        document["declared"][0]["current_sha256"] = "0" * 64
        problems = self._problems_with_drift(document)["harness drift declared"]
        self.assertTrue(
            any("stale drift declaration" in problem for problem in problems),
            problems,
        )

    def test_an_obsolete_declaration_is_detected(self) -> None:
        # A declaration for a module that matches the frozen record again is
        # stale paperwork, and would quietly excuse a future real drift.
        document = self._drift_document()
        document["declared"].append(
            {
                "path": "benchmark/outcome.py",
                "frozen_sha256": "0" * 64,
                "current_sha256": "0" * 64,
                "date": "2026-09-03",
                "reason": "fabricated by this test",
                "behaviour_preserved": True,
                "evidence": "none",
                "affects_frozen_results": False,
                "note": "in-memory test fixture; never written to disk",
            }
        )
        problems = self._problems_with_drift(document)["harness drift declared"]
        self.assertTrue(
            any("obsolete drift declaration" in problem for problem in problems),
            problems,
        )

    def _drift_document(self) -> dict[str, Any]:
        document: dict[str, Any] = json.loads(
            (_ROOT / HARNESS_DRIFT_PATH).read_text(encoding="utf-8")
        )
        return document

    def _problems_with_drift(self, document: dict[str, Any]) -> dict[str, list[str]]:
        return self._problems_with_swapped_file(HARNESS_DRIFT_PATH, document)

    def _problems_with_pin(self, pin: dict[str, object]) -> dict[str, list[str]]:
        return self._problems_with_swapped_file(PIN_PATH, pin)

    def _problems_with_swapped_file(
        self, relative: Path, payload: object
    ) -> dict[str, list[str]]:
        # Override only this read in memory. A parallel agent must never see
        # a temporary false pin or drift declaration on the shared filesystem.
        path = _ROOT / relative
        original = path.read_bytes()
        original_read = Path.read_text
        wire = json.dumps(payload, indent=2, sort_keys=True) + "\n"

        def read_fixture(candidate: Path, *args: Any, **kwargs: Any) -> str:
            return (
                wire if candidate == path else original_read(candidate, *args, **kwargs)
            )

        with (
            patch.object(
                Path,
                "read_text",
                autospec=True,
                side_effect=read_fixture,
            ),
            patch.object(
                Path,
                "write_text",
                side_effect=AssertionError("shared checks must not write"),
            ),
            patch.object(
                Path,
                "write_bytes",
                side_effect=AssertionError("shared checks must not write"),
            ),
        ):
            result = run_all(_ROOT)
        self.assertEqual(original, path.read_bytes())
        return result


if __name__ == "__main__":
    unittest.main()
