"""G2: the opt-in `--benchmark-evidence` block and its fail-closed policy.

Driven through the real CLI entry point (`local.cli.main`), matching the
discipline in test_cli_m18d_verification_closure.py: the serializer is never
called directly, so every assertion here is about what a real run emits.
"""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from core_engine.parsers import LanguageId
from core_engine.verifiers.contracts.finding_limits import (
    MAX_FINDING_TARGET_PATH_PARTS,
)
from core_engine.verifiers.project_verification import (
    ProjectVerificationLimitation,
    ProjectVerificationLimitationScope,
)
from local.benchmark.bounded_evidence_text import bounded_evidence_text
from local.benchmark.constants import (
    MAX_EVIDENCE_STRING_CHARS,
    MAX_EVIDENCE_TARGET_PATH_PARTS,
)
from local.benchmark.limitation_evidence import limitation_evidence
from local.benchmark.project_relative_evidence_path import (
    OUTSIDE_PROJECT_PATH,
    project_relative_evidence_path,
)
from local.benchmark.project_verification_benchmark_evidence import (
    project_verification_benchmark_evidence,
)
from local.benchmark.redact_filesystem_paths import REDACTED_PATH
from local.benchmark.target_path_evidence import target_path_evidence
from local.cli.exit_code import ExitCode
from local.cli.main import main
from local.cli.pipeline_stage import PipelineStage
from local.cli.run_project_frontend import run_project_frontend
from local.sandbox.constants import (
    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from local.sandbox.create_frontend_worker_request import (
    create_frontend_worker_request,
)
from local.sandbox.run_docker_frontend import run_docker_frontend
from local.sandbox.sandbox_execution_error import SandboxExecutionError
from tests.unit.test_docker_scan_sandbox import _DockerScanLifecycle

# Interprocedural taint reaching a shell sink across a call: SAT.
SAT_SOURCE = (
    "import subprocess\n\n"
    "def target(cmd):\n"
    "    subprocess.run(cmd, shell=True)\n\n"
    "def entry(x):\n"
    "    target(x)\n\n"
    "entry(input())\n"
)
# Taint reaches the sink, but shlex.quote neutralizes it there: the candidate
# reaches the solver and comes back UNSAT. This is the safe-abstention case,
# and the one a schema built only around findings cannot express at all.
UNSAT_SOURCE = (
    "import subprocess\n"
    "import shlex\n\n"
    "def target(cmd):\n"
    "    subprocess.run(shlex.quote(cmd), shell=True)\n\n"
    "def entry(x):\n"
    "    target(x)\n\n"
    "entry(input())\n"
)
# Taint reaches a list-form sink the neutralization model does not resolve:
# the candidate reaches the solver and comes back UNKNOWN, not UNSAT. The
# distinction between this and UNSAT_SOURCE is exactly what the benchmark
# scores, and the public report collapses both into "no findings".
UNKNOWN_SOURCE = (
    "import subprocess\n\n"
    "def target(cmd):\n"
    "    subprocess.run(['ls', cmd], shell=True)\n\n"
    "def entry(x):\n"
    "    target(x)\n\n"
    "entry(input())\n"
)
# Dynamic attribute dispatch the family profile cannot model: coverage gap.
COVERAGE_GAP_SOURCE = (
    "import os\n\n"
    "def run(name, value):\n"
    "    getattr(os, name)(value)\n\n"
    "run(input(), input())\n"
)
NO_FINDINGS_SOURCE = "def run():\n    print('no sinks here')\n"


def _scan(
    source: str,
    *,
    benchmark_evidence: bool = True,
    extra: tuple[str, ...] = (),
) -> tuple[int, dict[str, Any], str]:
    with tempfile.TemporaryDirectory() as directory:
        Path(directory, "app.py").write_bytes(source.encode("utf-8"))
        return _scan_in(
            directory, benchmark_evidence=benchmark_evidence, extra=extra
        )


def _scan_in(
    directory: str,
    *,
    benchmark_evidence: bool = True,
    extra: tuple[str, ...] = (),
) -> tuple[int, dict[str, Any], str]:
    arguments = ["scan", directory, "--format", "json"]
    if benchmark_evidence:
        arguments.append("--benchmark-evidence")
    arguments.extend(extra)
    stdout = io.StringIO()
    stderr = io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        exit_code = main(arguments)
    raw = stdout.getvalue()
    report: dict[str, Any] = json.loads(raw) if raw.strip() else {}
    return exit_code, report, stderr.getvalue()


def _evidence(source: str) -> dict[str, Any]:
    _exit_code, report, _stderr = _scan(source)
    return report["benchmark_evidence"]


class BenchmarkEvidenceOptInTests(unittest.TestCase):
    def test_flag_omitted_never_adds_the_block(self) -> None:
        _exit_code, report, _stderr = _scan(
            NO_FINDINGS_SOURCE, benchmark_evidence=False
        )

        self.assertNotIn("benchmark_evidence", report)

    def test_evidence_never_alters_the_default_report_fields(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(SAT_SOURCE.encode("utf-8"))
            _code, without_flag, _e1 = _scan_in(directory, benchmark_evidence=False)
            _code2, with_flag, _e2 = _scan_in(directory, benchmark_evidence=True)
        with_flag.pop("benchmark_evidence")

        # parse_cache hit/miss counts legitimately differ between the cold
        # first run and the warm second run (see
        # test_multifile_scan_is_deterministic_and_never_claims_safe);
        # strip that debug metric before comparing everything else.
        for report in (without_flag, with_flag):
            for stage in report["stages"]:
                if stage["name"] == "parsers":
                    del stage["metrics"]["parse_cache"]

        self.assertEqual(without_flag, with_flag)

    def test_schema_version_is_the_declared_contract(self) -> None:
        evidence = _evidence(SAT_SOURCE)

        self.assertEqual(evidence["schema_version"], "aegis.benchmark-evidence.v1")


class BenchmarkEvidenceSolverOutcomeTests(unittest.TestCase):
    def test_sat_candidate_is_retained_with_its_finding(self) -> None:
        exit_code, report, _stderr = _scan(SAT_SOURCE)
        evidence = report["benchmark_evidence"]

        self.assertEqual(exit_code, ExitCode.FINDINGS_PRESENT)
        evaluations = evidence["candidate_evaluations"]
        self.assertTrue(evaluations, "a SAT fixture must retain a candidate")
        satisfied = [
            value
            for value in evaluations
            if value["violation_evaluation"]["solver_result"] == "sat"
        ]
        self.assertTrue(satisfied)
        self.assertTrue(any(value["produced_finding"] for value in satisfied))
        self.assertEqual(evidence["finding_count"], len(evidence["findings"]))
        self.assertGreater(evidence["finding_count"], 0)

    def test_every_finding_maps_back_to_a_retained_candidate(self) -> None:
        evidence = _evidence(SAT_SOURCE)

        evaluated = {
            value["candidate_id"] for value in evidence["candidate_evaluations"]
        }
        for finding in evidence["findings"]:
            self.assertIn(finding["candidate_id"], evaluated)

    def test_unsat_candidate_is_retained_without_a_finding(self) -> None:
        # The core gap this schema closes: a safe abstention leaves an
        # explicit solver record, not merely the absence of a finding.
        evidence = _evidence(UNSAT_SOURCE)

        self.assertEqual(evidence["finding_count"], 0)
        unsatisfied = [
            value
            for value in evidence["candidate_evaluations"]
            if value["violation_evaluation"]["solver_result"] == "unsat"
        ]
        self.assertTrue(
            unsatisfied, "the neutralized fixture must retain an UNSAT candidate"
        )
        for value in unsatisfied:
            self.assertFalse(value["produced_finding"])
            self.assertEqual(
                value["neutralization_outcome"], "effective_for_context"
            )

    def test_unknown_candidate_is_retained_and_distinct_from_unsat(self) -> None:
        evidence = _evidence(UNKNOWN_SOURCE)

        self.assertEqual(evidence["finding_count"], 0)
        unknown = [
            value
            for value in evidence["candidate_evaluations"]
            if value["violation_evaluation"]["solver_result"] == "unknown"
        ]
        self.assertTrue(
            unknown, "the unmodeled-sink fixture must retain an UNKNOWN candidate"
        )
        for value in unknown:
            self.assertFalse(value["produced_finding"])

    def test_all_three_solver_outcomes_are_reachable_and_distinguishable(
        self,
    ) -> None:
        # Without this, "no findings" would be a single undifferentiated
        # bucket and false-assurance could not be attributed to a cause.
        observed = {
            source_name: {
                value["violation_evaluation"]["solver_result"]
                for value in _evidence(source)["candidate_evaluations"]
            }
            for source_name, source in (
                ("sat", SAT_SOURCE),
                ("unsat", UNSAT_SOURCE),
                ("unknown", UNKNOWN_SOURCE),
            )
        }

        self.assertIn("sat", observed["sat"])
        self.assertIn("unsat", observed["unsat"])
        self.assertIn("unknown", observed["unknown"])

    def test_retained_solver_results_are_declared_contract_values(self) -> None:
        allowed = {"sat", "unsat", "unknown"}
        for source in (SAT_SOURCE, UNSAT_SOURCE, UNKNOWN_SOURCE):
            with self.subTest(source=source.splitlines()[0]):
                evaluations = _evidence(source)["candidate_evaluations"]
                self.assertTrue(evaluations)
                for value in evaluations:
                    self.assertIn(
                        value["violation_evaluation"]["solver_result"], allowed
                    )
                    self.assertIn(value["path_evaluation"]["solver_result"], allowed)

    def test_abstention_is_visible_as_completeness_and_limitations(self) -> None:
        evidence = _evidence(UNKNOWN_SOURCE)

        self.assertEqual(evidence["completeness"], "partial")
        self.assertEqual(evidence["limitation_count"], len(evidence["limitations"]))
        self.assertTrue(evidence["limitations"])
        for limitation in evidence["limitations"]:
            self.assertTrue(limitation["reason_code"])


class BenchmarkEvidenceCoverageTests(unittest.TestCase):
    def test_family_coverage_gaps_are_reported_with_reason_codes(self) -> None:
        evidence = _evidence(COVERAGE_GAP_SOURCE)

        coverage = evidence["family_coverage_results"]
        self.assertTrue(coverage)
        gaps = [gap for value in coverage for gap in value["gaps"]]
        self.assertTrue(gaps, "the dynamic-dispatch fixture must produce a gap")
        for gap in gaps:
            self.assertTrue(gap["reason_code"])
            self.assertGreaterEqual(gap["occurrence_count"], 1)
            self.assertIn("start_line", gap["sample_span"])

    def test_coverage_counts_match_the_public_report(self) -> None:
        _exit_code, report, _stderr = _scan(COVERAGE_GAP_SOURCE)
        evidence = report["benchmark_evidence"]

        public = report["coverage"]["family_coverage"]
        self.assertEqual(
            public["gap_occurrences"],
            sum(
                gap["occurrence_count"]
                for value in evidence["family_coverage_results"]
                for gap in value["gaps"]
            ),
        )
        self.assertEqual(
            public["project_verification_result_id"], evidence["result_id"]
        )


class BenchmarkEvidenceDisclosureTests(unittest.TestCase):
    def test_no_absolute_host_path_appears_anywhere_in_the_block(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(SAT_SOURCE.encode("utf-8"))
            _exit_code, report, _stderr = _scan_in(directory)
            serialized = json.dumps(report["benchmark_evidence"])

        self.assertNotIn(directory, serialized)
        self.assertNotIn(directory.replace("\\", "\\\\"), serialized)

    def test_paths_are_project_relative(self) -> None:
        evidence = _evidence(SAT_SOURCE)

        for coverage in evidence["family_coverage_results"]:
            self.assertEqual(coverage["path"], "app.py")

    def test_no_source_text_appears_anywhere_in_the_block(self) -> None:
        evidence = _evidence(SAT_SOURCE)
        serialized = json.dumps(evidence)

        # Distinctive identifiers from the fixture body: spans and hashes may
        # locate this code, but its text must never be republished.
        for fragment in ("subprocess.run", "shell=True", "def target", "input()"):
            self.assertNotIn(fragment, serialized)

    def test_every_collection_declares_whether_it_was_truncated(self) -> None:
        evidence = _evidence(SAT_SOURCE)

        for flag in (
            "rule_results_truncated",
            "candidate_evaluations_truncated",
            "findings_truncated",
            "family_coverage_results_truncated",
            "limitations_truncated",
        ):
            self.assertIn(flag, evidence)
            self.assertIsInstance(evidence[flag], bool)
        self.assertFalse(evidence["project_input"]["modules_truncated"])


class BenchmarkEvidenceBoundsTests(unittest.TestCase):
    """Budgets clip and say so; they never silently drop or grow unbounded."""

    def test_oversized_text_is_clipped_and_marked(self) -> None:
        clipped = bounded_evidence_text("x" * (MAX_EVIDENCE_STRING_CHARS + 50))

        self.assertTrue(clipped.endswith("...[truncated]"))
        self.assertEqual(
            len(clipped), MAX_EVIDENCE_STRING_CHARS + len("...[truncated]")
        )

    def test_text_within_budget_is_returned_unchanged(self) -> None:
        value = "y" * MAX_EVIDENCE_STRING_CHARS

        self.assertEqual(bounded_evidence_text(value), value)

    def test_truncation_flag_is_set_when_a_collection_exceeds_its_budget(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(SAT_SOURCE.encode("utf-8"))
            result = run_project_frontend(
                directory, LanguageId.PYTHON, PipelineStage.VERIFICATION
            )
            verification = result.verification_result
            assert verification is not None
            with patch(
                "local.benchmark.project_verification_benchmark_evidence"
                ".MAX_EVIDENCE_COVERAGE_RESULTS",
                0,
            ):
                clipped = project_verification_benchmark_evidence(
                    verification, directory
                )

        self.assertEqual(clipped["family_coverage_results"], [])
        self.assertTrue(clipped["family_coverage_results_truncated"])
        # The real count survives truncation, so a scorer can detect it.
        self.assertGreater(clipped["family_coverage_result_count"], 0)

    def test_target_path_reports_its_true_length_and_clip_flag(self) -> None:
        long_path = tuple(f"part{index}" for index in range(64))

        clipped = target_path_evidence(long_path)

        self.assertEqual(clipped["part_count"], 64)
        self.assertTrue(clipped["truncated"])
        self.assertEqual(len(clipped["parts"]), MAX_EVIDENCE_TARGET_PATH_PARTS)

    def test_target_path_within_budget_is_not_marked_truncated(self) -> None:
        evidence = target_path_evidence(("subprocess", "run"))

        self.assertEqual(evidence["parts"], ["subprocess", "run"])
        self.assertEqual(evidence["part_count"], 2)
        self.assertFalse(evidence["truncated"])

    def test_target_path_budget_matches_the_engine_contract(self) -> None:
        # A tighter budget here would silently rename a sink the engine
        # accepts whole; a looser one would be unreachable.
        self.assertEqual(
            MAX_EVIDENCE_TARGET_PATH_PARTS, MAX_FINDING_TARGET_PATH_PARTS
        )

    def test_path_escaping_the_project_is_replaced_with_a_marker(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            escaped = project_relative_evidence_path(
                str(Path(outside, "secret.py")), str(Path(outside, "project"))
            )

        self.assertEqual(escaped, OUTSIDE_PROJECT_PATH)


class BenchmarkEvidenceFreeTextRedactionTests(unittest.TestCase):
    """Free text is engine-composed prose; a path can hide anywhere inside it."""

    def test_windows_path_embedded_in_a_sentence_is_redacted(self) -> None:
        leaked = r"Could not resolve C:\Users\private-user\secret.py during analysis"

        cleaned = bounded_evidence_text(leaked)

        self.assertNotIn("private-user", cleaned)
        self.assertNotIn("secret.py", cleaned)
        self.assertIn(REDACTED_PATH, cleaned)
        self.assertTrue(cleaned.startswith("Could not resolve "))

    def test_posix_home_path_is_redacted(self) -> None:
        cleaned = bounded_evidence_text("failed at /home/someone/app/secret.py here")

        self.assertNotIn("someone", cleaned)
        self.assertIn(REDACTED_PATH, cleaned)

    def test_unc_share_is_redacted(self) -> None:
        cleaned = bounded_evidence_text(r"read \\fileserver\share\secret.py failed")

        self.assertNotIn("fileserver", cleaned)
        self.assertIn(REDACTED_PATH, cleaned)

    def test_ordinary_prose_survives_redaction_unchanged(self) -> None:
        detail = "Composed interprocedural violation constraint returned UNKNOWN."

        self.assertEqual(bounded_evidence_text(detail), detail)

    def test_a_contractually_valid_limitation_cannot_leak_a_path(self) -> None:
        limitation = ProjectVerificationLimitation(
            limitation_id="a" * 64,
            scope=ProjectVerificationLimitationScope.CANDIDATE,
            rule_id="rule",
            rule_version="1.0.0",
            candidate_id="b" * 64,
            reason_code="unresolved_import",
            detail=r"Could not resolve C:\Users\private-user\secret.py",
        )

        serialized = json.dumps(limitation_evidence(limitation))

        self.assertNotIn("private-user", serialized)
        self.assertNotIn("secret.py", serialized)

    def test_redaction_runs_before_truncation(self) -> None:
        # A path sitting past the cut must not survive by being clipped away
        # from the redactor's view -- or worse, half-clipped into the output.
        leaked = ("filler " * 200) + r"C:\Users\private-user\secret.py"

        cleaned = bounded_evidence_text(leaked)

        self.assertNotIn("private-user", cleaned)


class BenchmarkEvidencePolicyTests(unittest.TestCase):
    def test_flag_is_hidden_from_user_facing_scan_help(self) -> None:
        stdout = io.StringIO()
        with redirect_stdout(stdout), self.assertRaises(SystemExit):
            main(["scan", "--help"])

        self.assertNotIn("--benchmark-evidence", stdout.getvalue())

    def test_text_format_is_refused_instead_of_silently_dropping_evidence(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(SAT_SOURCE.encode("utf-8"))
            stderr = io.StringIO()
            with redirect_stdout(io.StringIO()), redirect_stderr(stderr):
                exit_code = main(
                    ["scan", directory, "--benchmark-evidence", "--format", "text"]
                )

        self.assertEqual(exit_code, ExitCode.SANDBOX_ERROR)
        self.assertIn("requires --format json", stderr.getvalue())

    def _container_scan(self, lifecycle: _DockerScanLifecycle) -> None:
        with tempfile.TemporaryDirectory() as directory:
            Path(directory, "app.py").write_bytes(SAT_SOURCE.encode("utf-8"))
            run_docker_frontend(
                directory,
                LanguageId.PYTHON,
                PipelineStage.VERIFICATION,
                "scan",
                0,
                process_runner=lifecycle,
                benchmark_evidence=True,
            )

    def test_a_baseline_only_image_is_refused_before_container_creation(
        self,
    ) -> None:
        # An image with no capability label predates v3 and speaks baseline
        # only; starting a container just to have the worker reject the
        # request would still have started a container.
        lifecycle = _DockerScanLifecycle()

        with self.assertRaises(SandboxExecutionError) as raised:
            self._container_scan(lifecycle)

        self.assertIn("does not support benchmark evidence", str(raised.exception))
        self.assertFalse(
            any(
                call[0][1:3] == ["container", "create"] for call in lifecycle.calls
            ),
            "no container may be created for a baseline-only image",
        )

    def test_an_image_advertising_an_older_maximum_is_refused(self) -> None:
        lifecycle = _DockerScanLifecycle(
            image_max_protocol=SCAN_WORKER_PROTOCOL_VERSION
        )

        with self.assertRaises(SandboxExecutionError):
            self._container_scan(lifecycle)

        self.assertFalse(
            any(call[0][1:3] == ["container", "create"] for call in lifecycle.calls)
        )

    def test_an_image_advertising_v3_is_allowed_to_run(self) -> None:
        lifecycle = _DockerScanLifecycle(
            image_max_protocol=BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
        )

        self._container_scan(lifecycle)

        self.assertTrue(
            any(call[0][1:3] == ["container", "create"] for call in lifecycle.calls),
            "a v3-capable image must be allowed to run",
        )

    def test_an_unknown_advertised_maximum_is_rejected(self) -> None:
        lifecycle = _DockerScanLifecycle(image_max_protocol="aegis.frontend-worker/9")

        with self.assertRaises(SandboxExecutionError) as raised:
            self._container_scan(lifecycle)

        self.assertIn("unknown maximum worker protocol", str(raised.exception))

    def test_inspect_and_doctor_never_accept_the_flag(self) -> None:
        for command in ("inspect", "doctor"):
            with (
                self.subTest(command=command), redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit),
            ):
                main([command, "--benchmark-evidence"])


class FrozenV2WireFormatTests(unittest.TestCase):
    """Golden bytes for the v2 request the already-signed image expects.

    Pinned as an exact literal, not as a diff against v3. A diff only proves
    the two agree with each other; if both drifted together, the frozen
    container image would start rejecting ordinary scans and this suite would
    stay green. Changing this literal means the distributed image can no
    longer run -- treat a failure here as a release-blocking event, not a
    fixture to update.
    """

    GOLDEN_V2_REQUEST = (
        '{"changed_relative_paths":["app.py"],"command":"scan",'
        '"cpu_limit_seconds":600,"detail_limit":0,'
        '"excluded_dirs":["vendored"],"language_id":"python",'
        '"memory_limit_bytes":2147483648,'
        '"parse_cache_root":"/aegis-tmp/cache","project_path":"/workspace",'
        '"protocol_version":"aegis.frontend-worker/2.0.0",'
        '"stop_after":"verification"}'
    )

    def _golden_request(self, *, benchmark_evidence: bool) -> str:
        return create_frontend_worker_request(
            "/workspace",
            LanguageId.PYTHON,
            PipelineStage.VERIFICATION,
            "scan",
            0,
            2_147_483_648,
            600,
            "/aegis-tmp/cache",
            ("vendored",),
            ("app.py",),
            benchmark_evidence,
        )

    def test_ordinary_request_matches_the_golden_bytes_exactly(self) -> None:
        self.assertEqual(
            self._golden_request(benchmark_evidence=False),
            self.GOLDEN_V2_REQUEST,
        )

    def test_evidence_request_differs_from_the_golden_bytes(self) -> None:
        self.assertNotEqual(
            self._golden_request(benchmark_evidence=True),
            self.GOLDEN_V2_REQUEST,
        )


class BenchmarkEvidenceWorkerProtocolTests(unittest.TestCase):
    """The frozen v2 wire format must stay byte-identical for ordinary scans."""

    def _request(self, *, benchmark_evidence: bool) -> str:
        return create_frontend_worker_request(
            "C:\\project",
            LanguageId.PYTHON,
            PipelineStage.VERIFICATION,
            "scan",
            0,
            1_073_741_824,
            60,
            "C:\\cache",
            (),
            None,
            benchmark_evidence,
        )

    def test_ordinary_request_is_unchanged_v2_without_the_new_key(self) -> None:
        request = json.loads(self._request(benchmark_evidence=False))

        self.assertNotIn("benchmark_evidence", request)
        self.assertEqual(
            request["protocol_version"], SCAN_WORKER_PROTOCOL_VERSION
        )

    def test_evidence_request_declares_v3_and_carries_the_key(self) -> None:
        request = json.loads(self._request(benchmark_evidence=True))

        self.assertIs(request["benchmark_evidence"], True)
        self.assertEqual(
            request["protocol_version"], BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
        )

    def test_only_the_protocol_version_and_new_key_differ(self) -> None:
        v2 = json.loads(self._request(benchmark_evidence=False))
        v3 = json.loads(self._request(benchmark_evidence=True))
        del v3["benchmark_evidence"]
        v3["protocol_version"] = v2["protocol_version"]

        self.assertEqual(v2, v3)


if __name__ == "__main__":
    unittest.main()
