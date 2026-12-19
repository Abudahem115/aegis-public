"""Preservation refuses tampering without ever editing shared evidence."""

import hashlib
import importlib
import io
import unittest
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from benchmark.audit.shared_checks.check_retained_v2_results_are_immutable import (
    check_retained_v2_results_are_immutable,
)
from benchmark.audit.shared_checks.retained_v2_results import (
    RETAINED_V2_COMMIT,
    RETAINED_V2_RESULTS,
)
from benchmark.audit.shared_invariants import run_all

_ROOT = Path(__file__).resolve().parents[2]
_MODULE = importlib.import_module(
    "benchmark.audit.shared_checks.check_retained_v2_results_are_immutable"
)
_RELATIVE = "docs/benchmarks/results/synthetic-retained.json"
_WIRE = b"retained"
_ANCHORS = ((_RELATIVE, len(_WIRE), hashlib.sha256(_WIRE).hexdigest()),)


class RetainedV2ResultGuardTests(unittest.TestCase):
    def _linked_path(self, candidate: Path, *, selected: Path, enabled: bool) -> bool:
        return enabled and candidate == selected

    def _check(self, wire: bytes, *, size: int | None = None) -> list[str]:
        with (
            patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(Path, "is_junction", return_value=False),
            patch.object(Path, "is_file", return_value=True),
            patch.object(
                Path,
                "stat",
                return_value=SimpleNamespace(
                    st_size=len(_WIRE) if size is None else size
                ),
            ),
            patch.object(Path, "open", return_value=io.BytesIO(wire)),
        ):
            return check_retained_v2_results_are_immutable(_ROOT, {})

    def test_real_retained_artifacts_match_without_writes(self) -> None:
        with (
            patch.object(Path, "write_bytes", side_effect=AssertionError("no writes")),
            patch.object(Path, "write_text", side_effect=AssertionError("no writes")),
        ):
            self.assertEqual([], check_retained_v2_results_are_immutable(_ROOT, {}))
        self.assertEqual("90284ea2c95232d5e3fb3d78a3f3257ed6c1e480", RETAINED_V2_COMMIT)
        self.assertEqual(2, len(RETAINED_V2_RESULTS))

    def test_isolated_positive_control_is_not_a_permanent_refusal(self) -> None:
        self.assertEqual([], self._check(_WIRE))

    def test_same_size_mutation_cannot_hide_behind_metadata(self) -> None:
        problems = self._check(b"Retained")
        self.assertTrue(any("bytes changed" in item for item in problems))

    def test_truncation_after_stat_is_rejected(self) -> None:
        self.assertTrue(self._check(_WIRE[:-1]))

    def test_growth_after_stat_is_rejected(self) -> None:
        self.assertTrue(self._check(_WIRE + b"unexpected"))

    def test_size_mismatch_is_rejected_before_opening(self) -> None:
        with (
            patch.object(Path, "open", side_effect=AssertionError("must not open")),
            patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(Path, "is_junction", return_value=False),
            patch.object(Path, "is_file", return_value=True),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_size=999)),
        ):
            problems = check_retained_v2_results_are_immutable(_ROOT, {})
        self.assertTrue(any("size changed" in item for item in problems))

    def test_missing_or_directory_target_is_rejected(self) -> None:
        with (
            patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(Path, "is_junction", return_value=False),
            patch.object(Path, "is_file", return_value=False),
            patch.object(Path, "open", side_effect=AssertionError("must not open")),
        ):
            problems = check_retained_v2_results_are_immutable(_ROOT, {})
        self.assertTrue(any("missing or not a file" in item for item in problems))

    def test_linked_file_or_ancestor_is_rejected_before_opening(self) -> None:
        for component in (_ROOT, _ROOT / "docs", _ROOT / _RELATIVE):
            for predicate in ("is_symlink", "is_junction"):
                with (
                    self.subTest(component=component, predicate=predicate),
                    patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS),
                    patch.object(
                        Path,
                        "is_symlink",
                        autospec=True,
                        side_effect=partial(
                            self._linked_path,
                            selected=component,
                            enabled=predicate == "is_symlink",
                        ),
                    ),
                    patch.object(
                        Path,
                        "is_junction",
                        autospec=True,
                        side_effect=partial(
                            self._linked_path,
                            selected=component,
                            enabled=predicate == "is_junction",
                        ),
                    ),
                    patch.object(
                        Path, "open", side_effect=AssertionError("must not open")
                    ),
                ):
                    problems = check_retained_v2_results_are_immutable(_ROOT, {})
                    self.assertTrue(any("linked path" in item for item in problems))

    def test_read_error_is_explicit_and_does_not_drop_other_artifact(self) -> None:
        with patch.object(Path, "open", side_effect=PermissionError("fixture")):
            problems = check_retained_v2_results_are_immutable(_ROOT, {})
        self.assertEqual(2, len(problems))
        self.assertTrue(
            all("unreadable (PermissionError)" in item for item in problems)
        )

    def test_historical_pin_cannot_override_v2_anchors(self) -> None:
        pin = {"scored_results": {row[0]: "0" * 64 for row in RETAINED_V2_RESULTS}}
        self.assertEqual([], check_retained_v2_results_are_immutable(_ROOT, pin))

    def test_growth_read_is_actually_bounded(self) -> None:
        stream = io.BytesIO(_WIRE + b"X" * 1_000_000)
        with (
            patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS),
            patch.object(Path, "is_symlink", return_value=False),
            patch.object(Path, "is_junction", return_value=False),
            patch.object(Path, "is_file", return_value=True),
            patch.object(
                Path, "stat", return_value=SimpleNamespace(st_size=len(_WIRE))
            ),
            patch.object(Path, "open", return_value=stream),
            patch.object(stream, "read", wraps=stream.read) as read,
        ):
            self.assertTrue(check_retained_v2_results_are_immutable(_ROOT, {}))
            read.assert_called_once_with(len(_WIRE) + 1)

    def test_full_preflight_includes_new_gate_and_cannot_ignore_failure(self) -> None:
        self.assertEqual([], run_all(_ROOT)["retained v2 results immutable"])
        with patch.object(_MODULE, "RETAINED_V2_RESULTS", _ANCHORS):
            self.assertTrue(run_all(_ROOT)["retained v2 results immutable"])


if __name__ == "__main__":
    unittest.main()
