"""Negative controls for the audit, not approval of the flawed pilot artifacts."""

import copy
import hashlib
import json
import subprocess
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from benchmark.audit.probe_frozen_patch_test import probe_frozen_patch_test
from benchmark.audit.validate_git_pin import validate_git_pin
from benchmark.audit.validate_rq6_observation_set import validate_rq6_observation_set


class GitPinAuditTests(unittest.TestCase):
    def test_short_or_command_like_refs_are_rejected_without_git(self) -> None:
        for revision in ("1fab7af", "HEAD", "--help", "a" * 39, "A" * 40, "a" * 41):
            with (
                self.subTest(revision=revision),
                patch("benchmark.audit.validate_git_pin.subprocess.run") as run,
            ):
                with self.assertRaises(ValueError):
                    validate_git_pin(Path.cwd(), revision)
                run.assert_not_called()

    def test_nonexistent_full_hash_is_not_accepted_by_its_prefix(self) -> None:
        result = subprocess.CompletedProcess([], 128, b"", b"missing")
        with (
            patch(
                "benchmark.audit.validate_git_pin.subprocess.run", return_value=result
            ),
            self.assertRaises(ValueError),
        ):
            validate_git_pin(Path.cwd(), "a" * 40)

    def test_tag_and_blob_objects_are_not_commits(self) -> None:
        for kind in (b"tag\n", b"blob\n"):
            with (
                self.subTest(kind=kind),
                patch(
                    "benchmark.audit.validate_git_pin.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, kind, b""),
                ),
                self.assertRaises(ValueError),
            ):
                validate_git_pin(Path.cwd(), "a" * 40)

    def test_committed_blob_is_checked_not_the_working_tree(self) -> None:
        raw = b"example\n"
        files = {
            "example.py": {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        }
        responses = [
            subprocess.CompletedProcess([], 0, b"commit\n", b""),
            subprocess.CompletedProcess([], 0, raw, b""),
        ]
        with patch(
            "benchmark.audit.validate_git_pin.subprocess.run", side_effect=responses
        ) as run:
            validate_git_pin(Path.cwd(), "a" * 40, files)
        self.assertEqual(
            run.call_args.args[0][1:], ["cat-file", "blob", "a" * 40 + ":example.py"]
        )

    def test_changed_hash_or_byte_count_is_rejected(self) -> None:
        for expected in (
            {"bytes": 1, "sha256": "0" * 64},
            {"bytes": 2, "sha256": hashlib.sha256(b"a").hexdigest()},
        ):
            with (
                self.subTest(expected=expected),
                patch(
                    "benchmark.audit.validate_git_pin.subprocess.run",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, b"commit\n", b""),
                        subprocess.CompletedProcess([], 0, b"a", b""),
                    ],
                ),
                self.assertRaises(ValueError),
            ):
                validate_git_pin(Path.cwd(), "a" * 40, {"app.py": expected})

    def test_unsafe_pinned_paths_are_rejected(self) -> None:
        for path in ("../app.py", "/app.py", "C:/app.py", "./app.py", "a\\app.py"):
            with (
                self.subTest(path=path),
                patch(
                    "benchmark.audit.validate_git_pin.subprocess.run",
                    return_value=subprocess.CompletedProcess([], 0, b"commit\n", b""),
                ),
                self.assertRaises(ValueError),
            ):
                validate_git_pin(Path.cwd(), "a" * 40, {path: {}})

    def test_actual_historical_typographical_pins_do_not_resolve(self) -> None:
        root = Path(__file__).resolve().parents[2]
        for name, field in (
            ("rq5-preregistration.json", "corpus_commit"),
            ("rq6-preregistration.json", "runner_commit"),
        ):
            record = json.loads(
                (root / "docs/benchmarks" / name).read_text(encoding="utf-8")
            )
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate_git_pin(root, record[field])


class PerformanceRunSetAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.project: dict[str, Any] = {
            "project_id": "example",
            "size_stratum": "small",
            "source_file_count": 3,
            "source_bytes": 100,
            "source_set_sha256": "a" * 64,
        }
        self.runs: list[dict[str, Any]] = [
            {
                **self.project,
                "run_index": run,
                "status": "passed",
                "failure": None,
                "controller_wall_seconds": 2.0,
                "peak_memory_bytes": 12345,
                "phase_timings_seconds": dict.fromkeys(
                    ("discovery", "validation", "parsers", "linking", "verification"),
                    0.1,
                ),
                "semantic_projection_sha256": "b" * 64,
            }
            for run in range(1, 6)
        ]

    def test_exact_five_run_set_passes(self) -> None:
        self.assertEqual(
            validate_rq6_observation_set(self.runs, [self.project]),
            {
                "runs": 5,
                "failed_runs": 0,
                "projects": 1,
                "semantically_deterministic_projects": 1,
            },
        )

    def test_missing_extra_duplicate_or_substituted_runs_are_rejected(self) -> None:
        for runs in (
            self.runs[:4],
            [*self.runs, self.runs[0]],
            [*self.runs[:4], {**self.runs[4], "run_index": 6}],
            [*self.runs[:4], {**self.runs[4], "project_id": "unexpected"}],
            [*self.runs[:4], self.runs[0]],
        ):
            with self.subTest(runs=runs), self.assertRaises(ValueError):
                validate_rq6_observation_set(runs, [self.project])

    def test_bool_and_string_run_indices_are_rejected(self) -> None:
        for index in (True, "1", 1.0):
            with self.subTest(index=index), self.assertRaises(ValueError):
                validate_rq6_observation_set(
                    [{**self.runs[0], "run_index": index}, *self.runs[1:]],
                    [self.project],
                )

    def test_manifest_context_drift_is_rejected(self) -> None:
        for field, value in (
            ("size_stratum", "large"),
            ("source_file_count", 4),
            ("source_bytes", 101),
            ("source_set_sha256", "c" * 64),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_rq6_observation_set(
                    [{**self.runs[0], field: value}, *self.runs[1:]], [self.project]
                )

    def test_missing_phase_is_rejected(self) -> None:
        runs = copy.deepcopy(self.runs)
        del runs[0]["phase_timings_seconds"]["verification"]
        with self.assertRaises(ValueError):
            validate_rq6_observation_set(runs, [self.project])

    def test_nonfinite_negative_bool_and_absent_timings_are_rejected(self) -> None:
        for duration in (float("nan"), float("inf"), -1, True, None):
            with self.subTest(duration=duration), self.assertRaises(ValueError):
                validate_rq6_observation_set(
                    [
                        {**self.runs[0], "controller_wall_seconds": duration},
                        *self.runs[1:],
                    ],
                    [self.project],
                )

    def test_missing_or_invalid_memory_is_not_zero(self) -> None:
        for peak in (None, 0, -1, True, 100.0):
            with self.subTest(peak=peak), self.assertRaises(ValueError):
                validate_rq6_observation_set(
                    [{**self.runs[0], "peak_memory_bytes": peak}, *self.runs[1:]],
                    [self.project],
                )

    def test_missing_or_invalid_semantic_hash_is_rejected(self) -> None:
        for digest in (None, "", "b" * 63):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                validate_rq6_observation_set(
                    [
                        {**self.runs[0], "semantic_projection_sha256": digest},
                        *self.runs[1:],
                    ],
                    [self.project],
                )

    def test_failed_runs_are_retained_but_not_deterministic_successes(self) -> None:
        failed = {
            **self.runs[0],
            "status": "failed",
            "failure": "timeout",
            "controller_wall_seconds": None,
            "phase_timings_seconds": None,
            "peak_memory_bytes": None,
            "semantic_projection_sha256": None,
        }
        result = validate_rq6_observation_set([failed, *self.runs[1:]], [self.project])
        self.assertEqual(result["failed_runs"], 1)
        self.assertEqual(result["semantically_deterministic_projects"], 0)

    def test_failure_cannot_carry_successful_measurements(self) -> None:
        with self.assertRaises(ValueError):
            validate_rq6_observation_set(
                [
                    {**self.runs[0], "status": "failed", "failure": "error"},
                    *self.runs[1:],
                ],
                [self.project],
            )

    def test_semantic_disagreement_is_reported_not_majority_voted(self) -> None:
        changed = {**self.runs[0], "semantic_projection_sha256": "c" * 64}
        result = validate_rq6_observation_set([changed, *self.runs[1:]], [self.project])
        self.assertEqual(result["semantically_deterministic_projects"], 0)

    def test_empty_duplicate_projects_and_wrong_repetition_policy_are_rejected(
        self,
    ) -> None:
        for projects, repeat in (
            ([], 5),
            ([self.project, self.project], 5),
            ([self.project], 4),
            ([self.project], True),
        ):
            with self.subTest(repeat=repeat), self.assertRaises(ValueError):
                validate_rq6_observation_set(self.runs, projects, repeat)

    def test_actual_thirty_observations_pass_retained_field_checks(self) -> None:
        root = Path(__file__).resolve().parents[2] / "docs/benchmarks"
        manifest = json.loads(
            (root / "rq6-performance-manifest.json").read_text(encoding="utf-8")
        )
        observations = [
            json.loads(line)
            for line in (root / "results/rq6-performance-observations.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
        ]
        result = validate_rq6_observation_set(observations, manifest["projects"])
        self.assertEqual(
            result,
            {
                "runs": 30,
                "failed_runs": 0,
                "projects": 6,
                "semantically_deterministic_projects": 6,
            },
        )


class PatchTestAdequacyAuditTests(unittest.TestCase):
    def test_frozen_suite_passes_without_app_and_with_broken_app(self) -> None:
        root = Path(__file__).resolve().parents[2] / "benchmark/datasets/rq5-patch"
        for sample in sorted(root.iterdir()):
            with self.subTest(sample=sample.name):
                result = probe_frozen_patch_test(
                    (sample / "tests/test_greeting.py").read_bytes()
                )
                self.assertEqual(
                    result,
                    {
                        "passes_without_application": True,
                        "passes_with_application_that_raises": True,
                    },
                    "This reproduces inadequate tests; it does NOT qualify patches.",
                )

    def test_unreviewed_test_bytes_never_execute(self) -> None:
        with patch("benchmark.audit.probe_frozen_patch_test.subprocess.run") as run:
            with self.assertRaises(ValueError):
                probe_frozen_patch_test(b"import app\n")
            run.assert_not_called()
