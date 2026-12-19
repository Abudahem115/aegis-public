"""Test draft governance and control orchestration without executing fixtures."""

import ast
import copy
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from benchmark.rq5.build_instrument_draft import build_instrument_draft
from benchmark.rq5.instrument_cli import main
from benchmark.rq5.run_instrument_controls import run_instrument_controls
from benchmark.rq5.validate_instrument_draft import validate_instrument_draft
from local.patching.create_functional_test_result import create_functional_test_result
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus
from tests.unit.frozen_engine_only import frozen_engine_only


@frozen_engine_only
class RQ5DraftTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[2]
        cls.draft = build_instrument_draft(cls.root)

    def test_accepting_criterion_does_not_freeze_or_score_samples(self) -> None:
        self.assertFalse(self.draft["frozen"])
        self.assertFalse(self.draft["scored_runs_authorized"])
        self.assertFalse(self.draft["final_patch_write_authorized"])
        self.assertIsNone(self.draft["corpus_commit"])
        self.assertEqual(self.draft["human_sample_review"], "NOT_RECORDED")
        self.assertEqual(len(self.draft["samples"]), 3)
        for sample in self.draft["samples"]:
            self.assertEqual(len(sample["files"]), 4)
            self.assertEqual(len(sample["controls"]), 3)

    def test_draft_reproduces_exactly(self) -> None:
        validate_instrument_draft(self.root, self.draft)

    def test_changed_policy_or_fake_approval_is_refused(self) -> None:
        for field, value in (
            ("frozen", True),
            ("frozen", 0),
            ("scored_runs_authorized", True),
            ("human_sample_review", "APPROVED"),
        ):
            with self.subTest(field=field, value=value):
                changed = {**self.draft, field: value}
                with self.assertRaises(ValueError):
                    validate_instrument_draft(self.root, changed)

    def test_tampered_controls_are_refused_before_executor(self) -> None:
        changed = copy.deepcopy(self.draft)
        changed["samples"][0]["controls"][0]["expected_status"] = "passed"
        with patch(
            "benchmark.rq5.run_instrument_controls.run_docker_functional_test"
        ) as runner:
            with self.assertRaises(ValueError):
                run_instrument_controls(self.root, changed, runner)
            runner.assert_not_called()

    def test_changed_test_bytes_are_refused_before_executor(self) -> None:
        original = Path.read_bytes
        altered = (
            self.root
            / "benchmark/datasets/rq5-patch-v2/RQ5V2-CWE78-LOCAL/tests/test_behavior.py"
        )

        def read_bytes(path: Path) -> bytes:
            raw = original(path)
            return raw + b"\n" if path == altered else raw

        with (
            patch.object(Path, "read_bytes", read_bytes),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test"
            ) as runner,
        ):
            with self.assertRaises(ValueError):
                run_instrument_controls(self.root, self.draft, runner)
            runner.assert_not_called()

    def test_production_draft_modules_keep_one_function_per_file(self) -> None:
        paths = list((self.root / "benchmark/rq5").glob("*.py"))
        for sample in self.draft["samples"]:
            paths.extend(
                (
                    self.root / "benchmark/datasets/rq5-patch-v2" / sample["sample_id"]
                ).glob("*.py")
            )
        for path in paths:
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_bytes())
                self.assertLessEqual(
                    sum(
                        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for node in tree.body
                    ),
                    1,
                )

    def test_fixture_tests_contain_direct_and_integration_assertions(self) -> None:
        for sample in self.draft["samples"]:
            path = (
                self.root
                / "benchmark/datasets/rq5-patch-v2"
                / sample["sample_id"]
                / "tests/test_behavior.py"
            )
            tree = ast.parse(path.read_bytes())
            classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
            self.assertEqual(
                [node.name for node in classes],
                ["FunctionalBehaviorTests", "IntegrationBehaviorTests"],
            )
            self.assertEqual(
                [
                    len(
                        [node for node in cls.body if isinstance(node, ast.FunctionDef)]
                    )
                    for cls in classes
                ],
                [2, 2],
            )
            # Structural check only. Real pass/fail needs the Docker control run.
            self.assertFalse(
                any(isinstance(node, ast.Assert) for node in ast.walk(tree))
            )

    def test_cli_refuses_existing_output_before_running_controls(self) -> None:
        with (
            patch(
                "sys.argv",
                [
                    "instrument",
                    "run-controls",
                    "--output",
                    str(self.root / "pyproject.toml"),
                ],
            ),
            patch("benchmark.rq5.instrument_cli.run_instrument_controls") as runner,
        ):
            with self.assertRaises(FileExistsError):
                main()
            runner.assert_not_called()


@frozen_engine_only
class RQ5ControlExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[2]
        cls.draft = build_instrument_draft(cls.root)

    def _result(
        self, phase: FunctionalTestPhase, status: FunctionalTestStatus
    ) -> FunctionalTestResult:
        image = str(self.draft["functional_test_image"])
        completed = status in {FunctionalTestStatus.PASSED, FunctionalTestStatus.FAILED}
        exit_code = (
            0
            if status is FunctionalTestStatus.PASSED
            else 1
            if status is FunctionalTestStatus.FAILED
            else None
        )
        return create_functional_test_result(
            phase,
            status,
            image,
            image,
            exit_code,
            completed,
            0.1,
            "Mocked orchestration evidence; not a live control run.",
        )

    def _successful_controls(self) -> list[FunctionalTestResult]:
        return [
            result
            for _ in range(3)
            for result in (
                self._result(FunctionalTestPhase.BASELINE, FunctionalTestStatus.PASSED),
                self._result(FunctionalTestPhase.PATCHED, FunctionalTestStatus.FAILED),
                self._result(FunctionalTestPhase.PATCHED, FunctionalTestStatus.FAILED),
                self._result(FunctionalTestPhase.PATCHED, FunctionalTestStatus.FAILED),
            )
        ]

    def test_success_means_instrument_sensitivity_not_repair_success(self) -> None:
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                side_effect=self._successful_controls(),
            ) as runner,
        ):
            report = run_instrument_controls(self.root, self.draft, runner)
        self.assertEqual(runner.call_count, 12)
        self.assertTrue(report["instrument_controls_satisfied"])
        self.assertFalse(report["security_evaluated"])
        self.assertFalse(report["repair_success_measured"])
        self.assertFalse(report["final_patch_write_authorized"])

    def test_always_green_suite_does_not_qualify(self) -> None:
        results = self._successful_controls()
        results[1] = self._result(
            FunctionalTestPhase.PATCHED, FunctionalTestStatus.PASSED
        )
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                side_effect=results,
            ) as runner,
        ):
            report = run_instrument_controls(self.root, self.draft, runner)
        self.assertFalse(report["instrument_controls_satisfied"])

    def test_mutant_tool_error_is_not_a_detected_regression(self) -> None:
        results = self._successful_controls()
        results[1] = self._result(
            FunctionalTestPhase.PATCHED, FunctionalTestStatus.ERROR
        )
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                side_effect=results,
            ) as runner,
        ):
            report = run_instrument_controls(self.root, self.draft, runner)
        self.assertFalse(report["records"][1]["expectation_met"])
        self.assertFalse(report["instrument_controls_satisfied"])

    def test_failing_baseline_leaves_controls_not_run(self) -> None:
        results = [
            self._result(FunctionalTestPhase.BASELINE, FunctionalTestStatus.FAILED)
            for _ in range(3)
        ]
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                side_effect=results,
            ) as runner,
        ):
            report = run_instrument_controls(self.root, self.draft, runner)
        self.assertEqual(runner.call_count, 3)
        self.assertEqual(
            sum(item["observed_status"] == "not_run" for item in report["records"]), 9
        )
        self.assertFalse(report["instrument_controls_satisfied"])

    def test_wrong_phase_is_rejected(self) -> None:
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                return_value=self._result(
                    FunctionalTestPhase.PATCHED, FunctionalTestStatus.PASSED
                ),
            ) as runner,
            self.assertRaises(ValueError),
        ):
            run_instrument_controls(self.root, self.draft, runner)

    def test_different_image_cannot_supply_passing_evidence(self) -> None:
        result = replace(
            self._result(FunctionalTestPhase.BASELINE, FunctionalTestStatus.PASSED),
            image_id="sha256:" + "f" * 64,
        )
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                return_value=result,
            ) as runner,
            self.assertRaises(ValueError),
        ):
            run_instrument_controls(self.root, self.draft, runner)

    def test_failed_status_without_discovered_tests_is_not_evidence(self) -> None:
        result = replace(
            self._result(FunctionalTestPhase.BASELINE, FunctionalTestStatus.FAILED),
            tests_discovered=False,
        )
        with (
            patch("benchmark.rq5.run_instrument_controls.validate_instrument_draft"),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                return_value=result,
            ) as runner,
            self.assertRaises(ValueError),
        ):
            run_instrument_controls(self.root, self.draft, runner)

    def test_drift_after_first_run_aborts_before_another_container(self) -> None:
        with (
            patch(
                "benchmark.rq5.run_instrument_controls.validate_instrument_draft",
                side_effect=[None, None, ValueError("changed")],
            ),
            patch(
                "benchmark.rq5.run_instrument_controls.run_docker_functional_test",
                side_effect=self._successful_controls(),
            ) as runner,
        ):
            with self.assertRaises(ValueError):
                run_instrument_controls(self.root, self.draft, runner)
            self.assertEqual(runner.call_count, 1)
