"""Contract and refusal tests; applications only execute in separately run Docker tests."""

import ast
import copy
import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import Mock, patch

from benchmark.canonical_json_sha256 import canonical_json_sha256
from benchmark.rq5_measurement.cli import main
from benchmark.rq5_measurement.control_expectations import control_expectations
from benchmark.rq5_measurement.create_measurement_manifest import (
    create_measurement_manifest,
)
from benchmark.rq5_measurement.functional_result_record import functional_result_record
from benchmark.rq5_measurement.measurement_summary import measurement_summary
from benchmark.rq5_measurement.proposal_scores import proposal_scores
from benchmark.rq5_measurement.run_case_suite import run_case_suite
from benchmark.rq5_measurement.run_measurement import run_measurement
from benchmark.rq5_measurement.run_security_controls import run_security_controls
from benchmark.rq5_measurement.validate_measurement_manifest import (
    validate_measurement_manifest,
)
from benchmark.rq5_measurement.validate_measurement_results import (
    validate_measurement_results,
)
from benchmark.rq5_measurement.validate_security_controls import (
    validate_security_controls,
)
from local.patching.create_functional_test_result import create_functional_test_result
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus
from tests.unit.frozen_engine_only import frozen_engine_only


@frozen_engine_only
class RQ5MeasurementTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.root = Path(__file__).resolve().parents[2]
        cls.manifest = create_measurement_manifest(
            cls.root, "19f2474dfc15d87ebcfb6cc33285615421347a2c"
        )
        cls.image = cls.manifest["functional_test_image"]

    def result(self, status: str = "passed", phase: str = "patched") -> dict[str, Any]:
        outcome = create_functional_test_result(
            FunctionalTestPhase(phase),
            FunctionalTestStatus(status),
            self.image,
            self.image,
            0 if status == "passed" else 1,
            True,
            0.01,
            "unit fixture",
        )
        return functional_result_record(outcome, self.image, FunctionalTestPhase(phase))

    def controls(self) -> dict[str, Any]:
        records = [
            {
                "sample_id": sample,
                "variant": variant,
                "axis": axis,
                "expected_status": status,
                "result": self.result(
                    status, "baseline" if variant == "original" else "patched"
                ),
            }
            for (sample, variant, axis), status in control_expectations(
                self.manifest["sample_ids"]
            ).items()
        ]
        report: dict[str, Any] = {
            "schema_version": "aegis.rq5-security-controls/2.0.0",
            "status": "CONTROLS_PASSED_NOT_SCORED",
            "manifest_payload_sha256": self.manifest["manifest_payload_sha256"],
            "records": records,
        }
        report["result_payload_sha256"] = canonical_json_sha256(report)
        return report

    def record(
        self,
        *,
        static: bool = True,
        functional: bool = True,
        integration: bool = True,
        dynamic: bool = True,
    ) -> dict[str, Any]:
        source = "def fixed():\n    return 1\n"
        return {
            "proposal": {
                "proposal_id": "unit-id",
                "state": "verified_pending_approval" if static else "escalated_manual",
                "security_verified": static,
                "after_sha256": hashlib.sha256(source.encode()).hexdigest(),
            },
            "patched_source": source,
            "baseline_valid": True,
            "status": "evaluated",
            "tests": {
                axis: self.result("passed" if passed else "failed")
                for axis, passed in (
                    ("functional", functional),
                    ("integration", integration),
                    ("security", dynamic),
                )
            },
        }

    def test_manifest_is_reproducible_without_claiming_human_review(self) -> None:
        validate_measurement_manifest(self.root, self.manifest, verify_git=False)
        self.assertTrue(self.manifest["fixtures_byte_frozen"])
        self.assertEqual(self.manifest["human_sample_review"], "NOT_RECORDED")
        self.assertFalse(self.manifest["academic_benchmark_closed"])
        self.assertFalse(self.manifest["final_patch_write_authorized"])

    def test_fake_review_and_bool_integer_substitution_are_refused(self) -> None:
        for key, value in (
            ("human_sample_review", "APPROVED"),
            ("fixtures_byte_frozen", 1),
            ("final_patch_write_authorized", True),
            ("proposal_limit", 1),
        ):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_measurement_manifest(
                    self.root, {**self.manifest, key: value}, verify_git=False
                )

    def test_guessed_commit_is_rejected_before_preview_or_docker(self) -> None:
        preview, runner = Mock(), Mock()
        with (
            patch(
                "benchmark.rq5_measurement.validate_measurement_manifest.validate_git_pin",
                side_effect=ValueError("unknown commit"),
            ),
            self.assertRaises(ValueError),
        ):
            run_measurement(
                self.root,
                self.manifest,
                self.controls(),
                preview_runner=preview,
                suite_runner=runner,
            )
        preview.assert_not_called()
        runner.assert_not_called()

    def test_source_drift_refuses_execution(self) -> None:
        original = Path.read_bytes
        changed = self.root / "benchmark/datasets/rq5-security-v2/cases.json"

        def altered(path: Path) -> bytes:
            raw = original(path)
            return raw + b" " if path == changed else raw

        with patch.object(Path, "read_bytes", altered), self.assertRaises(ValueError):
            validate_measurement_manifest(self.root, self.manifest, verify_git=False)

    def test_exact_thirty_control_matrix(self) -> None:
        expected = control_expectations(self.manifest["sample_ids"])
        self.assertEqual(len(expected), 30)
        self.assertEqual(sum(value == "failed" for value in expected.values()), 9)
        validate_security_controls(self.manifest, self.controls())

    def test_control_executor_reaches_all_thirty_checks(self) -> None:
        expected = control_expectations(self.manifest["sample_ids"])
        visited: list[tuple[str, str, str]] = []

        def runner(
            root: Path,
            sample: str,
            axis: str,
            image: str,
            relative: str | None,
            replacement: bytes | None,
        ) -> dict[str, Any]:
            variant = (
                "original"
                if replacement is None
                else "block_all"
                if b"intentionally disabled" in replacement
                else "reference"
            )
            visited.append((sample, variant, axis))
            self.assertEqual(image, self.image)
            return self.result(
                expected[(sample, variant, axis)],
                "baseline" if variant == "original" else "patched",
            )

        with patch(
            "benchmark.rq5_measurement.run_security_controls.validate_measurement_manifest"
        ):
            controls = run_security_controls(self.root, self.manifest, runner)
        validate_security_controls(self.manifest, controls)
        self.assertEqual(visited, list(expected))

    def test_missing_duplicate_wrong_image_and_discovery_rejected_after_rehash(
        self,
    ) -> None:
        for kind in (
            "missing",
            "duplicate",
            "image",
            "discovery",
            "exit",
            "phase",
            "status",
            "manifest",
        ):
            report = self.controls()
            if kind == "missing":
                report["records"].pop()
            elif kind == "duplicate":
                report["records"][-1] = copy.deepcopy(report["records"][0])
            elif kind == "manifest":
                report["manifest_payload_sha256"] = "0" * 64
            else:
                field, value = {
                    "image": ("image_id", "sha256:" + "0" * 64),
                    "discovery": ("tests_discovered", False),
                    "exit": ("container_exit_code", False),
                    "phase": ("phase", "final"),
                    "status": ("status", "error"),
                }[kind]
                report["records"][0]["result"][field] = value
            report.pop("result_payload_sha256")
            report["result_payload_sha256"] = canonical_json_sha256(report)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                validate_security_controls(self.manifest, report)

    def test_unqualified_controls_refuse_measurement_before_preview(self) -> None:
        controls = self.controls()
        controls["records"].pop()
        preview, runner = Mock(), Mock()
        with (
            patch(
                "benchmark.rq5_measurement.run_measurement.validate_measurement_manifest"
            ),
            self.assertRaises(ValueError),
        ):
            run_measurement(
                self.root,
                self.manifest,
                controls,
                preview_runner=preview,
                suite_runner=runner,
            )
        preview.assert_not_called()
        runner.assert_not_called()

    def test_all_three_conjuncts_are_required(self) -> None:
        self.assertTrue(proposal_scores(self.record())["combined"])
        for axis in ("static", "functional", "integration", "dynamic"):
            with self.subTest(axis=axis):
                self.assertFalse(
                    proposal_scores(self.record(**{axis: False}))["combined"]
                )

    def test_valid_run_reaches_preview_and_both_baselines_for_all_samples(self) -> None:
        preview = Mock(return_value=Mock(evaluations=[]))
        suite = Mock(return_value=self.result(phase="baseline"))
        serialized: dict[str, Any] = {
            "findings": {
                "total": 0,
                "unsupported_finding_ids": [],
                "deferred_finding_ids": [],
            },
            "proposals": [],
        }
        events = io.StringIO()
        with (
            patch(
                "benchmark.rq5_measurement.run_measurement.validate_measurement_manifest"
            ),
            patch(
                "benchmark.rq5_measurement.run_measurement.patch_run_to_dict",
                return_value=serialized,
            ),
        ):
            report = run_measurement(
                self.root, self.manifest, self.controls(), events, preview, suite
            )
        self.assertEqual(preview.call_count, 3)
        self.assertEqual(suite.call_count, 6)
        self.assertEqual(report["summary"]["zero_proposal_samples"], 3)
        self.assertEqual(report["status"], "DEVELOPMENT_MEASUREMENT_COMPLETE")
        self.assertEqual(len(events.getvalue().splitlines()), 6)

    def test_preview_failure_is_not_zero_findings_or_a_passing_measurement(
        self,
    ) -> None:
        preview, suite = Mock(side_effect=RuntimeError("preview unavailable")), Mock()
        with patch(
            "benchmark.rq5_measurement.run_measurement.validate_measurement_manifest"
        ):
            report = run_measurement(
                self.root,
                self.manifest,
                self.controls(),
                preview_runner=preview,
                suite_runner=suite,
            )
        self.assertEqual(report["status"], "DEVELOPMENT_MEASUREMENT_INCOMPLETE")
        self.assertEqual(report["summary"]["invalid_or_unmeasured_samples"], 3)
        self.assertEqual(report["summary"]["zero_proposal_samples"], 0)
        suite.assert_not_called()

    def test_deferred_findings_prevent_completion(self) -> None:
        preview = Mock(return_value=Mock(evaluations=[]))
        suite = Mock(return_value=self.result(phase="baseline"))
        serialized: dict[str, Any] = {
            "findings": {"deferred_finding_ids": ["deferred-id"]},
            "proposals": [],
        }
        with (
            patch(
                "benchmark.rq5_measurement.run_measurement.validate_measurement_manifest"
            ),
            patch(
                "benchmark.rq5_measurement.run_measurement.patch_run_to_dict",
                return_value=serialized,
            ),
        ):
            report = run_measurement(
                self.root,
                self.manifest,
                self.controls(),
                preview_runner=preview,
                suite_runner=suite,
            )
        self.assertEqual(report["status"], "DEVELOPMENT_MEASUREMENT_INCOMPLETE")
        self.assertEqual(report["summary"]["deferred_findings"], 3)

    def test_blocking_all_is_not_a_success(self) -> None:
        scores = proposal_scores(self.record(functional=False, integration=False))
        self.assertTrue(scores["security"])
        self.assertFalse(scores["combined"])

    def test_dynamic_pass_does_not_overrule_static_uncertainty(self) -> None:
        scores = proposal_scores(self.record(static=False))
        self.assertTrue(scores["dynamic_security"])
        self.assertFalse(scores["security"])

    def test_tool_error_and_missing_axis_do_not_pass(self) -> None:
        record = self.record()
        record["tests"]["functional"]["status"] = "error"
        self.assertFalse(proposal_scores(record)["combined"])
        del record["tests"]["functional"]
        self.assertFalse(proposal_scores(record)["combined"])

    def test_denominator_keeps_static_unverified_proposal(self) -> None:
        sample: dict[str, Any] = {
            "status": "evaluated",
            "baseline_tests": {},
            "proposals": [self.record(), self.record(static=False)],
        }
        summary = measurement_summary([sample])
        self.assertEqual(
            summary["axes"]["combined"], {"passed": 1, "denominator": 2, "rate": 0.5}
        )
        self.assertEqual(summary["axes"]["functional"]["denominator"], 2)

    def test_empty_denominator_is_not_perfect_success(self) -> None:
        summary = measurement_summary([])
        self.assertIsNone(summary["axes"]["combined"]["rate"])
        self.assertIsNone(summary["final_applied_patch_success"]["rate"])

    def test_invalid_baseline_excluded_and_reported(self) -> None:
        record = self.record()
        record.update(baseline_valid=False, status="invalid_baseline", tests={})
        summary = measurement_summary(
            [{"status": "invalid_baseline", "proposals": [record]}]
        )
        self.assertEqual(summary["invalid_or_unmeasured_samples"], 1)
        self.assertEqual(summary["produced_proposals"], 1)
        self.assertEqual(summary["scored_proposals"], 0)

    def test_suite_selection_preserves_original_behavior_bytes(self) -> None:
        sample = self.manifest["sample_ids"][0]

        def runner(
            phase: FunctionalTestPhase,
            project: str,
            image: str,
            relative: str | None,
            replacement: bytes | None,
        ) -> FunctionalTestResult:
            work = Path(project)
            self.assertEqual(
                (work / "behavior_contract.py").read_bytes(),
                (
                    self.root
                    / "benchmark/datasets/rq5-patch-v2"
                    / sample
                    / "tests/test_behavior.py"
                ).read_bytes(),
            )
            self.assertEqual(
                (work / "tests/test_selected.py").read_text(),
                "from behavior_contract import IntegrationBehaviorTests\n",
            )
            self.assertIsNone(replacement)
            return create_functional_test_result(
                phase, FunctionalTestStatus.PASSED, image, image, 0, True, 0.01, "unit"
            )

        self.assertEqual(
            run_case_suite(self.root, sample, "integration", self.image, runner=runner)[
                "status"
            ],
            "passed",
        )

    def test_security_witness_configuration_is_explicit(self) -> None:
        def runner(
            phase: FunctionalTestPhase,
            project: str,
            image: str,
            relative: str | None,
            replacement: bytes | None,
        ) -> FunctionalTestResult:
            config = json.loads((Path(project) / "security-config.json").read_text())
            self.assertTrue(config["expect_execution"])
            self.assertEqual(len(config["inputs"]), 5)
            return create_functional_test_result(
                phase, FunctionalTestStatus.PASSED, image, image, 0, True, 0.01, "unit"
            )

        run_case_suite(
            self.root,
            self.manifest["sample_ids"][0],
            "witness",
            self.image,
            runner=runner,
        )

    def test_overlay_cannot_replace_tests_or_escape_project(self) -> None:
        runner = Mock()
        for target in ("../outside.py", "tests/test_behavior.py", "C:/outside.py"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                run_case_suite(
                    self.root,
                    self.manifest["sample_ids"][0],
                    "security",
                    self.image,
                    target,
                    b"pass",
                    runner=runner,
                )
        runner.assert_not_called()

    def test_existing_output_refused_before_running(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            existing = Path(temp) / "evidence.json"
            existing.write_text("original", encoding="utf-8")
            with (
                patch("sys.argv", ["rq5", "measure", "--output", str(existing)]),
                patch("benchmark.rq5_measurement.cli.run_measurement") as runner,
                self.assertRaises(FileExistsError),
            ):
                main()
            runner.assert_not_called()
            self.assertEqual(existing.read_text(), "original")

    def test_production_one_function_per_file(self) -> None:
        for path in (self.root / "benchmark/rq5_measurement").glob("*.py"):
            with self.subTest(path=path.name):
                tree = ast.parse(path.read_bytes())
                self.assertLessEqual(
                    sum(
                        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                        for node in tree.body
                    ),
                    1,
                )

    def test_retained_metrics_recomputed_and_tampering_rejected(self) -> None:
        samples: list[dict[str, Any]] = []
        for sample_id in self.manifest["sample_ids"]:
            samples.append(
                {
                    "sample_id": sample_id,
                    "status": "evaluated",
                    "produced_proposal_count": 1,
                    "findings": {},
                    "baseline_tests": {
                        axis: self.result(phase="baseline")
                        for axis in ("functional", "integration")
                    },
                    "proposals": [self.record()],
                }
            )
        controls = self.controls()
        report: dict[str, Any] = {
            "manifest_payload_sha256": self.manifest["manifest_payload_sha256"],
            "controls_payload_sha256": controls["result_payload_sha256"],
            "analysis_isolation": "local_static_analysis_only",
            "academic_benchmark_closed": False,
            "write_performed": False,
            "human_sample_review": "NOT_RECORDED",
            "final_patch_write_authorized": False,
            "samples": samples,
            "summary": measurement_summary(samples),
            "status": "DEVELOPMENT_MEASUREMENT_COMPLETE",
        }
        report["result_payload_sha256"] = canonical_json_sha256(report)
        validate_measurement_results(self.manifest, controls, report)
        for kind in ("count", "source", "discovery", "sample", "review"):
            changed = copy.deepcopy(report)
            if kind == "count":
                changed["summary"]["axes"]["combined"]["passed"] = 99
            elif kind == "source":
                changed["samples"][0]["proposals"][0]["patched_source"] += "# different"
            elif kind == "discovery":
                changed["samples"][0]["proposals"][0]["tests"]["security"][
                    "tests_discovered"
                ] = False
            elif kind == "sample":
                changed["samples"].pop()
            else:
                changed["human_sample_review"] = "APPROVED"
            changed.pop("result_payload_sha256")
            changed["result_payload_sha256"] = canonical_json_sha256(changed)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                validate_measurement_results(self.manifest, controls, changed)
