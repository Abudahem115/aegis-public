"""Non-scored pre-G4 smoke path: guards, validators, and isolation."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any

from benchmark.observation import RunContext
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.run_smoke_test import SMOKE_PURPOSE
from benchmark.smoke_fixture_guard import (
    SmokeFixtureCollisionError,
    assert_fixture_is_not_benchmark_material,
)
from benchmark.validate_report_schema import (
    ReportSchemaError,
    validate_report_schema,
)

_REPO = Path(__file__).resolve().parents[2]
_ADVERSARIAL = _REPO / "benchmark/datasets/rq12-adversarial"


def _report() -> dict[str, Any]:
    return {
        "schema_version": "aegis.cli.frontend-report.v5",
        "coverage": {
            "security_verdict": "inconclusive",
            "finding_count": 0,
            "completeness": "partial",
            "limitation_count": 1,
        },
        "execution_environment": {
            "isolation": "docker_container",
            "image_signature_verification": "cosign_v3_bundle",
            "memory_measurement": {
                "schema_version": "aegis.memory-measurement/1.0.0",
                "method": "cgroup_v2_memory_peak_exact",
                "peak_memory_bytes": 49586176,
                "sampled": False,
            },
        },
        "benchmark_evidence": {"schema_version": "aegis.benchmark-evidence.v1"},
    }


class FixtureGuardTests(unittest.TestCase):
    def test_benchmark_sample_id_is_refused(self) -> None:
        with (
            tempfile.TemporaryDirectory() as directory,
            self.assertRaises(SmokeFixtureCollisionError),
        ):
            assert_fixture_is_not_benchmark_material(
                "AEGIS-ADV-CWE78-0001", Path(directory), repository_root=_REPO
            )

    def test_renamed_benchmark_content_is_refused(self) -> None:
        # An id-only check would pass this, which is why the digest is checked.
        source = _ADVERSARIAL / "AEGIS-ADV-CWE78-0001" / "app.py"
        if not source.exists():
            self.skipTest("adversarial dataset is not materialized")
        with tempfile.TemporaryDirectory() as directory:
            shutil.copy(source, Path(directory) / "innocent_name.py")

            with self.assertRaises(SmokeFixtureCollisionError):
                assert_fixture_is_not_benchmark_material(
                    "SMOKE-INNOCENT", Path(directory), repository_root=_REPO
                )

    def test_genuine_throwaway_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "unique_smoke.py").write_bytes(
                b"import os\n\nos.system('echo smoke-only-fixture')\n"
            )

            assert_fixture_is_not_benchmark_material(
                "SMOKE-UNIQUE", Path(directory), repository_root=_REPO
            )


class ReportSchemaTests(unittest.TestCase):
    def test_valid_report_passes(self) -> None:
        validate_report_schema(_report())

    def test_wrong_schema_version_is_rejected(self) -> None:
        report = _report()
        report["schema_version"] = "aegis.cli.frontend-report.v4"

        with self.assertRaises(ReportSchemaError):
            validate_report_schema(report)

    def test_unsigned_run_is_rejected(self) -> None:
        report = _report()
        report["execution_environment"]["image_signature_verification"] = (
            "explicitly_bypassed_by_internal_caller"
        )

        with self.assertRaises(ReportSchemaError):
            validate_report_schema(report)

    def test_process_isolation_is_rejected(self) -> None:
        report = _report()
        report["execution_environment"]["isolation"] = "worker_process"

        with self.assertRaises(ReportSchemaError):
            validate_report_schema(report)

    def test_sampled_memory_is_rejected(self) -> None:
        report = _report()
        report["execution_environment"]["memory_measurement"]["sampled"] = True

        with self.assertRaises(ReportSchemaError):
            validate_report_schema(report)

    def test_missing_evidence_block_is_rejected(self) -> None:
        report = _report()
        del report["benchmark_evidence"]

        with self.assertRaises(ReportSchemaError):
            validate_report_schema(report)

    def test_every_problem_is_reported_together(self) -> None:
        report = _report()
        report["schema_version"] = "wrong"
        del report["benchmark_evidence"]

        with self.assertRaises(ReportSchemaError) as raised:
            validate_report_schema(report)

        message = str(raised.exception)
        self.assertIn("schema_version", message)
        self.assertIn("benchmark_evidence", message)


class ObservationValidationTests(unittest.TestCase):
    def test_tool_failure_must_not_carry_an_analysis_hash(self) -> None:
        from dataclasses import replace

        from benchmark.build_observation import build_observation
        from benchmark.validate_observation import (
            ObservationValidationError,
            validate_observation,
        )

        context = _context()
        good = build_observation(
            "S1", 1, context, exit_code=8, raw_stdout="x", report=None,
            wall_seconds=1.0, failure_detail="docker down",
        )
        validate_observation(good)
        forged = replace(good, analysis_sha256="a" * 64)

        with self.assertRaises(ObservationValidationError):
            validate_observation(forged)

    def test_success_must_carry_an_analysis_hash(self) -> None:
        from dataclasses import replace

        from benchmark.build_observation import build_observation
        from benchmark.validate_observation import (
            ObservationValidationError,
            validate_observation,
        )

        good = build_observation(
            "S1", 1, _context(), exit_code=6, raw_stdout="x",
            report=_report(), wall_seconds=1.0,
        )
        validate_observation(good)

        with self.assertRaises(ObservationValidationError):
            validate_observation(replace(good, analysis_sha256=None))


class SmokeIsolationTests(unittest.TestCase):
    def test_smoke_entry_point_does_not_weaken_the_scored_runner(self) -> None:
        # The scored gates must be reachable only through run_sample, and the
        # smoke path must not import or call them.
        # Checked against parsed imports, not raw text, so the docstring
        # explaining the separation does not trip the assertion.
        import ast

        tree = ast.parse(
            Path("benchmark/run_smoke_test.py").read_text(encoding="utf-8")
        )
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                imported.update(alias.name for alias in node.names)
                if isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)

        self.assertNotIn("validate_experiment_preconditions", imported)
        self.assertNotIn("run_sample", imported)

    def test_scored_runner_still_enforces_every_gate(self) -> None:
        runner = Path("benchmark/run_sample.py").read_text(encoding="utf-8")

        self.assertIn("validate_experiment_preconditions", runner)
        self.assertIn("verify_engine_identity", runner)

    def test_smoke_output_is_stamped_non_scored(self) -> None:
        recorded = _REPO / "docs/benchmarks/smoke-nonscored/pre-g4-smoke-result.json"
        if not recorded.exists():
            self.skipTest("smoke result has not been produced on this host")
        result = json.loads(recorded.read_text(encoding="utf-8"))

        self.assertFalse(result["scored"])
        self.assertEqual(result["purpose"], SMOKE_PURPOSE)
        self.assertIn("no value here may appear", result["warning"].lower())

    def test_smoke_results_are_not_in_a_scored_results_directory(self) -> None:
        recorded = _REPO / "docs/benchmarks/smoke-nonscored"
        if not recorded.exists():
            self.skipTest("smoke result has not been produced on this host")

        self.assertIn("nonscored", recorded.name)
        for manifest_name in (
            "rq12-adversarial-manifest.json",
            "rq3-owasp-out-of-scope-manifest.json",
        ):
            manifest = json.loads(
                (_REPO / "docs/benchmarks" / manifest_name).read_text(
                    encoding="utf-8"
                )
            )
            ids = {s["sample_id"] for s in manifest["samples"]}
            self.assertNotIn("SMOKE-THROWAWAY-0001", ids)


def _context() -> RunContext:
    return RunContext(
        engine_commit=PILOT_CANDIDATE.engine_commit,
        engine_content_sha256=PILOT_CANDIDATE.engine_content_sha256,
        image_id=PILOT_CANDIDATE.image_id,
        signature_bundle_sha256=PILOT_CANDIDATE.signature_bundle_sha256,
        public_key_sha256=PILOT_CANDIDATE.public_key_sha256,
        dataset_commit="smoke",
        harness_commit="smoke",
        protocol_version="0.2.0-pilot",
    )


if __name__ == "__main__":
    unittest.main()
