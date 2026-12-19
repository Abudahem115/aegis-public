"""G4 harness: observation records, the sample runner, RQ4, and analysis."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from benchmark.analyze import analyze
from benchmark.build_observation import build_observation
from benchmark.build_preregistration import (
    MANIFESTS,
    PREREGISTRATION_SCHEMA_VERSION,
)
from benchmark.determinism_result import determinism_result
from benchmark.experiment_abort_error import ExperimentAbortError
from benchmark.frozen_candidate import FrozenCandidate
from benchmark.observation import Observation, RunContext
from benchmark.outcome import OutcomeCell
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.preflight_error import PreflightError
from benchmark.run_sample import run_sample

_CONTEXT = RunContext(
    engine_commit=PILOT_CANDIDATE.engine_commit,
    engine_content_sha256=PILOT_CANDIDATE.engine_content_sha256,
    image_id=PILOT_CANDIDATE.image_id,
    signature_bundle_sha256=PILOT_CANDIDATE.signature_bundle_sha256,
    public_key_sha256=PILOT_CANDIDATE.public_key_sha256,
    dataset_commit="d" * 40,
    harness_commit="h" * 40,
    protocol_version="0.2.0-pilot",
)


def _report(verdict: str = "findings_detected", findings: int = 1) -> dict[str, Any]:
    inconclusive = verdict == "inconclusive"
    return {
        "schema_version": "aegis.cli.frontend-report.v5",
        "command": "scan",
        "project": {"language": "python", "root": "/srv/sample"},
        "coverage": {
            "security_verdict": verdict,
            "finding_count": findings,
            "completeness": "partial" if inconclusive else "complete",
            "limitation_count": 1 if inconclusive else 0,
            "family_coverage": None,
        },
        "stages": [],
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
        "benchmark_evidence": {
            "schema_version": "aegis.benchmark-evidence.v1",
            "findings": [{"finding_id": "f1", "cwe_id": "CWE-78", "rule_id": "R1"}],
            "candidate_evaluations": [
                {"violation_evaluation": {"solver_result": "sat"}}
            ],
            "family_coverage_results": [
                {"gaps": [{"reason_code": "dynamic_or_unresolved_call_boundary"}]}
            ],
        },
    }


def _frozen_manifest() -> dict[str, Any]:
    return {
        "manifest_id": "test",
        "frozen": True,
        "sample_count": 1,
        "samples": [
            {
                "sample_id": "S1",
                "adjudication_status": "APPROVED",
                "adjudicated_by": "reviewer",
                "adjudicated_date": "2026-08-30",
                "adjudicated_label": "vulnerable",
                "files": [
                    {
                        "path": "app.py",
                        "sha256": hashlib.sha256(b"value = 1\n").hexdigest(),
                    }
                ],
            }
        ],
    }


def _approved(sample: str = "S1") -> dict[str, dict[str, Any]]:
    return {
        sample: {
            "adjudication_status": "APPROVED",
            "reviewer": "reviewer",
            "review_date": "2026-08-30",
            "security_ground_truth": "vulnerable",
            "scope_status": "in_scope",
        }
    }


def _scoped(scope: str, sample: str = "S1") -> dict[str, dict[str, Any]]:
    record = _approved(sample)
    record[sample]["scope_status"] = scope
    return record


def _observe(sample: str, index: int, report: dict[str, Any] | None,
             raw: str) -> Observation:
    exit_code = 8
    if report is not None:
        verdict = report["coverage"]["security_verdict"]
        exit_code = {
            "findings_detected": 1,
            "no_findings_detected": 0,
            "inconclusive": 6,
        }[verdict]
    return build_observation(
        sample, index, _CONTEXT, exit_code=exit_code, raw_stdout=raw,
        report=report, wall_seconds=1.0,
    )


def _write_closed_registration(root: Path, manifest: dict[str, Any]) -> None:
    manifest_path = root / MANIFESTS[0]
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_raw = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    manifest_path.write_bytes(manifest_raw)
    preregistration: dict[str, Any] = {
        "schema_version": PREREGISTRATION_SCHEMA_VERSION,
        "g4_status": "CLOSED",
        "hash_links_complete": True,
        "dataset_commits_complete": True,
        "harness_commit_verified": True,
        "closure_problem_count": 0,
        "closure_problems": [],
        "harness_commit": _CONTEXT.harness_commit,
        "engine": {
            "engine_commit": _CONTEXT.engine_commit,
            "engine_content_sha256": _CONTEXT.engine_content_sha256,
            "image_id": _CONTEXT.image_id,
            "signature_bundle_sha256": _CONTEXT.signature_bundle_sha256,
            "public_key_sha256": _CONTEXT.public_key_sha256,
            "protocol_version": _CONTEXT.protocol_version,
        },
        "manifests": {
            MANIFESTS[0]: {
                "present": True,
                "sha256": hashlib.sha256(manifest_raw).hexdigest(),
                "bytes": len(manifest_raw),
                "dataset_commit": _CONTEXT.dataset_commit,
            }
        },
    }
    preregistration_path = root / "docs/benchmarks/preregistration.json"
    preregistration_path.write_text(
        json.dumps(preregistration), encoding="utf-8"
    )


class ObservationTests(unittest.TestCase):
    def test_verdict_not_exit_code_is_authoritative(self) -> None:
        observation = build_observation(
            "S1", 1, _CONTEXT, exit_code=0, raw_stdout="{}",
            report=_report("findings_detected"), wall_seconds=1.0,
        )

        self.assertEqual(observation.observed_project_outcome, "findings_detected")
        self.assertEqual(observation.aegis_exit_code, 0)

    def test_absent_report_is_a_tool_failure_not_an_abstention(self) -> None:
        observation = build_observation(
            "S1", 1, _CONTEXT, exit_code=8, raw_stdout="boom",
            report=None, wall_seconds=1.0, failure_detail="docker down",
        )

        self.assertEqual(observation.observed_project_outcome, "tool_failure")
        self.assertIsNone(observation.analysis_sha256)

    def test_evidence_attribution_is_summarized(self) -> None:
        observation = _observe("S1", 1, _report(), "x")

        assert observation.evidence_summary is not None
        self.assertEqual(observation.evidence_summary["finding_cwe_ids"], ["CWE-78"])
        self.assertEqual(
            observation.evidence_summary["candidate_solver_results"], ["sat"]
        )

    def test_semantic_hash_ignores_volatile_memory(self) -> None:
        second = _report()
        second["execution_environment"]["memory_measurement"][
            "peak_memory_bytes"
        ] = 113614848

        one = _observe("S1", 1, _report(), "a")
        two = _observe("S1", 2, second, "b")

        self.assertEqual(one.analysis_sha256, two.analysis_sha256)
        self.assertNotEqual(one.raw_report_sha256, two.raw_report_sha256)


class RunnerTests(unittest.TestCase):
    def _fixture(self, directory: str) -> tuple[str, str, FrozenCandidate]:
        root = Path(directory)
        (root / "requirements").mkdir()
        (root / "requirements" / "runtime.lock").write_bytes(b"pinned\n")
        (root / "core_engine").mkdir()
        (root / "core_engine" / "a.py").write_bytes(b"x = 1\n")
        (root / "local").mkdir()
        (root / "local" / "b.py").write_bytes(b"y = 2\n")
        (root / "S1").mkdir()
        (root / "S1" / "app.py").write_bytes(b"value = 1\n")
        _write_closed_registration(root, _frozen_manifest())
        bundle = root / "bundle.json"
        bundle.write_bytes(b"bundle")
        key = root / "cosign.pub"
        key.write_bytes(b"key")
        from benchmark.engine_content_hash import engine_content_hash

        digest, count = engine_content_hash(str(root))
        candidate = FrozenCandidate(
            engine_commit="c" * 40,
            engine_content_sha256=digest,
            engine_file_count=count,
            image_id=_CONTEXT.image_id,
            signature_bundle_sha256=hashlib.sha256(b"bundle").hexdigest(),
            public_key_sha256=hashlib.sha256(b"key").hexdigest(),
            worker_protocol_evidence="aegis.frontend-worker/3.0.0",
            protocol_version="0.2.0-pilot",
        )
        return str(bundle), str(key), candidate

    def test_preflight_refuses_before_invoking_the_scan(self) -> None:
        called: list[bool] = []

        def invoker(_arguments: list[str]) -> tuple[int, str, str]:
            called.append(True)
            return (0, "{}", "")

        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._fixture(directory)
            (Path(directory) / "local" / "b.py").write_bytes(b"tampered\n")

            with self.assertRaises(PreflightError):
                run_sample(
                    "S1", Path(directory) / "S1", 1, _CONTEXT,
                    invoke_scan=invoker,
                    source_root=directory, signature_bundle_path=bundle,
                    public_key_path=key, candidate=candidate,
                    manifest_relative_path=MANIFESTS[0],
                    dataset_root=Path(directory),
                )

        self.assertEqual(called, [], "no scan may run once preflight fails")

    def test_malformed_output_becomes_a_tool_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._fixture(directory)

            observation = run_sample(
                "S1", Path(directory) / "S1", 1, _CONTEXT,
                invoke_scan=lambda _a: (8, "not json", "daemon down"),
                source_root=directory, signature_bundle_path=bundle,
                public_key_path=key, candidate=candidate,
                manifest_relative_path=MANIFESTS[0],
                dataset_root=Path(directory),
            )

        self.assertEqual(observation.observed_project_outcome, "tool_failure")

    def test_scan_is_invoked_on_the_signed_container_path(self) -> None:
        seen: list[list[str]] = []

        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate = self._fixture(directory)

            def invoker(arguments: list[str]) -> tuple[int, str, str]:
                seen.append(arguments)
                return (1, json.dumps(_report()), "")

            run_sample(
                "S1", Path(directory) / "S1", 1, _CONTEXT,
                invoke_scan=invoker,
                source_root=directory, signature_bundle_path=bundle,
                public_key_path=key, candidate=candidate,
                manifest_relative_path=MANIFESTS[0],
                dataset_root=Path(directory),
            )

        arguments = seen[0]
        self.assertIn("--isolation", arguments)
        self.assertIn("container", arguments)
        self.assertIn("--signature-bundle", arguments)
        self.assertIn("--benchmark-evidence", arguments)
        self.assertNotIn("--allow-unsigned-engine-image", arguments)


class DeterminismTests(unittest.TestCase):
    def test_identical_semantic_hashes_pass(self) -> None:
        observations = [_observe("S1", i, _report(), f"run{i}") for i in range(1, 6)]

        result = determinism_result("S1", observations)

        self.assertTrue(result.deterministic)
        self.assertEqual(len(set(result.raw_hashes)), 5)

    def test_a_tool_failure_makes_the_sample_non_deterministic(self) -> None:
        observations = [
            _observe("S1", 1, _report(), "a"),
            _observe("S1", 2, _report(), "b"),
            _observe("S1", 3, None, "c"),
        ]

        result = determinism_result("S1", observations)

        self.assertFalse(result.deterministic)
        self.assertEqual(result.tool_failure_count, 1)

    def test_a_changed_verdict_breaks_determinism(self) -> None:
        observations = [
            _observe("S1", 1, _report("findings_detected"), "a"),
            _observe("S1", 2, _report("no_findings_detected", 0), "b"),
        ]

        result = determinism_result("S1", observations)

        self.assertFalse(result.deterministic)


class AnalysisTests(unittest.TestCase):
    def _one(self, sample: str, verdict: str) -> Observation:
        findings = 1 if verdict == "findings_detected" else 0
        return _observe(sample, 1, _report(verdict, findings), "x")

    def _five(self, sample: str, verdict: str) -> list[Observation]:
        """A complete five-run set, which is what analyze now requires."""
        findings = 1 if verdict == "findings_detected" else 0
        return [
            _observe(sample, index, _report(verdict, findings), f"r{index}")
            for index in range(1, 6)
        ]

    def test_pending_adjudication_aborts_the_whole_analysis(self) -> None:
        # Not a sample exclusion: reporting the rest would present metrics
        # that look complete over a partially reviewed corpus.
        with self.assertRaises(ExperimentAbortError):
            analyze(
                [self._one("S1", "findings_detected")],
                {"S1": {"adjudication_status": "PENDING_HUMAN_REVIEW"}},
            )

    def test_missing_adjudication_entirely_aborts(self) -> None:
        with self.assertRaises(ExperimentAbortError):
            analyze([self._one("S1", "findings_detected")], {})

    def test_missing_reviewer_aborts(self) -> None:
        record = _approved()
        record["S1"]["reviewer"] = None

        with self.assertRaises(ExperimentAbortError):
            analyze([self._one("S1", "findings_detected")], record)

    def test_missing_review_date_aborts(self) -> None:
        record = _approved()
        record["S1"]["review_date"] = None

        with self.assertRaises(ExperimentAbortError):
            analyze([self._one("S1", "findings_detected")], record)

    def test_adjudicated_detection_is_a_true_positive(self) -> None:
        report = analyze(
            self._five("S1", "findings_detected"),
            _approved(),
        )

        self.assertEqual(report["outcome_cells"], {OutcomeCell.TRUE_POSITIVE.value: 1})

    def test_vulnerable_no_findings_is_false_assurance(self) -> None:
        report = analyze(
            self._five("S1", "no_findings_detected"),
            _approved(),
        )

        self.assertEqual(
            report["outcome_cells"], {OutcomeCell.FALSE_ASSURANCE.value: 1}
        )
        self.assertTrue(report["metrics"]["false_assurance_rate"]["one_sided_upper"])

    def test_out_of_scope_scores_abstention_only(self) -> None:
        report = analyze(
            self._five("S1", "inconclusive"),
            _scoped("out_of_scope"),
        )

        self.assertEqual(report["boundary_abstention_correct"], 1)
        self.assertEqual(report["metrics"]["precision"]["denominator"], 0)

    def test_memory_outliers_are_reported_across_the_five_run_set(self) -> None:
        # Mirrors the real observed series: one cold outlier among four warm
        # runs. Five is the protocol determinism count.
        observations = [self._one("S1", "findings_detected")]
        for index, peak in enumerate([49438720, 49512448, 49741824], start=2):
            report = _report()
            report["execution_environment"]["memory_measurement"][
                "peak_memory_bytes"
            ] = peak
            observations.append(_observe("S1", index, report, f"r{index}"))
        outlier = _report()
        outlier["execution_environment"]["memory_measurement"][
            "peak_memory_bytes"
        ] = 113614848
        observations.append(_observe("S1", 5, outlier, "r5"))

        result = analyze(observations, _approved())

        self.assertEqual(result["memory"]["S1"]["suspected_artefacts"], [113614848])

    def test_two_runs_cannot_identify_an_outlier(self) -> None:
        # An honest limitation: with two observations the median falls between
        # them, so neither can exceed twice it. The rule needs the full repeat
        # set to mean anything.
        second = _report()
        second["execution_environment"]["memory_measurement"][
            "peak_memory_bytes"
        ] = 113614848

        result = analyze(
            [self._one("S1", "findings_detected"), _observe("S1", 2, second, "y")],
            _approved(),
        )

        self.assertEqual(result["memory"]["S1"]["suspected_artefacts"], [])

    def test_report_is_json_serializable(self) -> None:
        json.dumps(analyze([self._one("S1", "inconclusive")], _approved()))


if __name__ == "__main__":
    unittest.main()
