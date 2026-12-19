"""Contract tests for the final signed-candidate measurement runner."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from benchmark.independent_cve.score_signed_candidate import (
    _accepted_by_both,
    _resolve_repository_path,
    _score_side,
    _summarize,
    _validate_source_files,
)


class SignedCandidateScoringTests(unittest.TestCase):
    def test_relative_registration_path_resolves_inside_repository(self) -> None:
        relative = Path(
            "docs/benchmarks/independent/"
            "pip-advisory-final-registration-2026-09-21.json"
        )

        resolved = _resolve_repository_path(relative)

        self.assertTrue(resolved.is_absolute())
        self.assertEqual(relative.as_posix(), resolved.relative_to(resolved.parents[3]).as_posix())

    def test_double_adjudication_fixes_exactly_sixteen_rows(self) -> None:
        accepted = _accepted_by_both()

        self.assertEqual(
            [7, 8, 9, 10, 11, 16, 17, 22, 23, 24, 26, 27, 28, 29, 35, 36],
            [number for number, _row in accepted],
        )

    def test_frozen_manifest_validates_all_accepted_source_bytes(self) -> None:
        data = (
            Path(__file__).resolve().parents[3]
            / "aegis-datasets"
            / "independent-pip-advisories-2026-09-15"
        )
        if not data.is_dir():
            self.skipTest("external frozen pip-advisory corpus is unavailable")

        _validate_source_files(data, _accepted_by_both())

    def test_frozen_manifest_rejects_missing_source_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            ValueError, "row 7 before source differs from the manifest"
        ):
            _validate_source_files(Path(directory), _accepted_by_both())

    def test_summary_keeps_tool_failures_out_of_confusion_cells(self) -> None:
        summary = _summarize(
            [
                {
                    "family": "CWE-772",
                    "before": {"reported": False, "error": "failure"},
                    "after": {"reported": False, "error": None},
                }
            ]
        )

        self.assertEqual(
            {
                "pairs": 1,
                "tp": 0,
                "fn": 0,
                "fp": 0,
                "tn": 1,
                "tool_failures": 1,
            },
            summary["CWE-772"],
        )

    @patch("benchmark.independent_cve.score_signed_candidate.run_docker_frontend")
    def test_scoring_uses_the_registered_signed_image(self, run: Mock) -> None:
        run.return_value.report = {
            "coverage": {
                "completeness": "partial",
                "security_verdict": "inconclusive",
            },
            "execution_environment": {
                "image_id": "sha256:" + "a" * 64,
                "image_signature_verification": "cosign_v3_bundle",
            },
            "findings": [],
        }
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "sample.py"
            source.write_text(
                "def vulnerable():\n    return 1\n", encoding="utf-8"
            )

            result = _score_side(
                source,
                "vulnerable",
                "CWE-772",
                "sha256:" + "a" * 64,
                Path("cosign.pub"),
                Path("bundle.json"),
            )

        self.assertTrue(result["function_found"])
        self.assertEqual("partial", result["completeness"])
        self.assertEqual("inconclusive", result["security_verdict"])
        kwargs = run.call_args.kwargs
        self.assertEqual("sha256:" + "a" * 64, kwargs["image_reference"])
        self.assertEqual("cosign.pub", kwargs["signing_key_path"])
        self.assertEqual("bundle.json", kwargs["signature_path"])


if __name__ == "__main__":
    unittest.main()
