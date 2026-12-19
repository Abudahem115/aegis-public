"""Abort conditions that stop a scored experiment rather than one sample."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from typing import Any

from benchmark.experiment_abort_error import ExperimentAbortError
from benchmark.failure_reasons import (
    ExperimentAbortReason,
    SampleExclusionReason,
)
from benchmark.validate_experiment_preconditions import (
    validate_experiment_preconditions,
)


def _manifest(root: Path, **overrides: Any) -> dict[str, Any]:
    sample = root / "S1"
    sample.mkdir(parents=True, exist_ok=True)
    payload = b"value = 1\n"
    (sample / "app.py").write_bytes(payload)
    manifest: dict[str, Any] = {
        "manifest_id": "test",
        "frozen": True,
        "sample_count": 1,
        "samples": [
            {
                "sample_id": "S1",
                "adjudication_status": "APPROVED",
                "adjudicated_by": "reviewer",
                "adjudicated_date": "2026-08-30",
                "files": [
                    {
                        "path": "app.py",
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                ],
            }
        ],
    }
    manifest.update(overrides)
    return manifest


def _reasons(error: ExperimentAbortError) -> set[ExperimentAbortReason]:
    return {reason for reason, _detail in error.reasons}


class VocabularySeparationTests(unittest.TestCase):
    def test_unresolved_adjudication_is_not_a_sample_exclusion(self) -> None:
        values = {reason.value for reason in SampleExclusionReason}

        self.assertNotIn("adjudication_not_approved", values)
        self.assertNotIn("missing_reviewer", values)

    def test_exclusion_vocabulary_cannot_excuse_a_bad_result(self) -> None:
        values = {reason.value for reason in SampleExclusionReason}

        self.assertEqual(
            values,
            {"out_of_declared_category", "parse_failure", "semantic_duplicate"},
        )


class PublicCliPathTests(unittest.TestCase):
    def test_runner_does_not_bypass_the_public_cli(self) -> None:
        # Protocol section 5 requires a semantic-parity preflight only for a
        # harness calling run_docker_frontend directly. This locks the
        # condition: switching to the direct path fails here and forces the
        # parity work before any scored run. Checked against parsed code, not
        # raw text, so the explanatory docstring does not trip it.
        import ast

        tree = ast.parse(Path("benchmark/run_sample.py").read_text(encoding="utf-8"))
        imported: set[str] = set()
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.ImportFrom, ast.Import)):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                called.add(node.func.id)

        self.assertNotIn("run_docker_frontend", imported)
        self.assertNotIn("run_docker_frontend", called)
        self.assertIn("--isolation", Path(
            "benchmark/run_sample.py"
        ).read_text(encoding="utf-8"))


class PreconditionTests(unittest.TestCase):
    def test_fully_prepared_experiment_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            validate_experiment_preconditions(_manifest(root), dataset_root=root)

    def test_unfrozen_manifest_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(
                    _manifest(root, frozen=False), dataset_root=root
                )

        self.assertIn(
            ExperimentAbortReason.MANIFEST_NOT_FROZEN, _reasons(raised.exception)
        )

    def test_unapproved_sample_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            manifest["samples"][0]["adjudication_status"] = "PENDING_HUMAN_REVIEW"

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.ADJUDICATION_NOT_APPROVED,
            _reasons(raised.exception),
        )

    def test_missing_reviewer_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            manifest["samples"][0]["adjudicated_by"] = None

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.MISSING_REVIEWER, _reasons(raised.exception)
        )

    def test_missing_review_date_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            manifest["samples"][0]["adjudicated_date"] = None

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.MISSING_REVIEW_DATE, _reasons(raised.exception)
        )

    def test_edited_sample_source_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            (root / "S1" / "app.py").write_bytes(b"value = 2\n")

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
            _reasons(raised.exception),
        )

    def test_sample_count_mismatch_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(
                    _manifest(root, sample_count=99),
                    dataset_root=root,
                )

        self.assertIn(
            ExperimentAbortReason.MANIFEST_SAMPLE_COUNT_MISMATCH,
            _reasons(raised.exception),
        )

    def test_every_violation_is_reported_at_once(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root, frozen=False)
            manifest["samples"][0]["adjudication_status"] = "PENDING_HUMAN_REVIEW"
            manifest["samples"][0]["adjudicated_by"] = None

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        found = _reasons(raised.exception)
        self.assertIn(ExperimentAbortReason.MANIFEST_NOT_FROZEN, found)
        self.assertIn(ExperimentAbortReason.ADJUDICATION_NOT_APPROVED, found)
        self.assertIn(ExperimentAbortReason.MISSING_REVIEWER, found)

    def test_current_synthetic_manifest_passes_dataset_preconditions(self) -> None:
        # G4 closure freezes and adjudicates the committed corpus. The complete
        # manifest must now pass the same source-integrity gate used per run.
        import json

        manifest = json.loads(
            Path("docs/benchmarks/rq12-adversarial-manifest.json").read_text(
                encoding="utf-8"
            )
        )

        validate_experiment_preconditions(
            manifest,
            dataset_root=Path("benchmark/datasets/rq12-adversarial"),
        )

    def test_external_source_sha256_is_verified(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            sample = manifest["samples"][0]
            payload = (root / "S1" / "app.py").read_bytes()
            sample.pop("files")
            sample["source_sha256"] = hashlib.sha256(payload).hexdigest()

            validate_experiment_preconditions(manifest, dataset_root=root)
            (root / "S1" / "app.py").write_bytes(b"tampered\n")

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
            _reasons(raised.exception),
        )

    def test_external_source_cannot_be_absent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            sample = manifest["samples"][0]
            sample.pop("files")
            sample["source_sha256"] = "a" * 64
            (root / "S1" / "app.py").unlink()

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
            _reasons(raised.exception),
        )

    def test_manifest_source_path_cannot_escape_the_sample_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = _manifest(root)
            outside = root / "outside.py"
            outside.write_bytes(b"value = 1\n")
            manifest["samples"][0]["files"] = [
                {
                    "path": "../outside.py",
                    "sha256": hashlib.sha256(outside.read_bytes()).hexdigest(),
                }
            ]

            with self.assertRaises(ExperimentAbortError) as raised:
                validate_experiment_preconditions(manifest, dataset_root=root)

        self.assertIn(
            ExperimentAbortReason.SOURCE_INTEGRITY_MISMATCH,
            _reasons(raised.exception),
        )
