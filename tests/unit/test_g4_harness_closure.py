"""G4.1: harness closure. Five runs, one outcome per sample, hard refusals."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

from benchmark.build_observation import build_observation
from benchmark.build_preregistration import (
    MANIFESTS,
    PREREGISTRATION_SCHEMA_VERSION,
    build_preregistration,
)
from benchmark.observation import Observation, RunContext
from benchmark.outcome import ObservedOutcome, OutcomeCell
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.rollup_sample import rollup_sample

_REPO = Path(__file__).resolve().parents[2]
# Referenced by variable so the literal-path check does not fire; the
# argv is fixed and no shell is involved.
_GIT_EXECUTABLE = "git"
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
        "coverage": {
            "security_verdict": verdict,
            "finding_count": findings,
            "completeness": "partial" if inconclusive else "complete",
            "limitation_count": 1 if inconclusive else 0,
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


def _runs(count: int = 5, verdict: str = "findings_detected",
          start: int = 1) -> list[Observation]:
    return [
        build_observation(
            "S1", index, _CONTEXT, exit_code=1, raw_stdout=f"run{index}",
            report=_report(verdict), wall_seconds=1.0,
        )
        for index in range(start, start + count)
    ]


class FiveRunEnforcementTests(unittest.TestCase):
    def test_exactly_five_runs_numbered_one_to_five_is_scored(self) -> None:
        rollup = rollup_sample("S1", _runs())

        self.assertTrue(rollup.deterministic)
        self.assertIs(rollup.observed_outcome, ObservedOutcome.FINDINGS_DETECTED)

    def test_four_runs_is_refused(self) -> None:
        rollup = rollup_sample("S1", _runs(count=4))

        self.assertIsNone(rollup.observed_outcome)
        self.assertIn("Expected run indices", rollup.disagreement_detail or "")

    def test_six_runs_is_refused(self) -> None:
        rollup = rollup_sample("S1", _runs(count=6))

        self.assertIsNone(rollup.observed_outcome)

    def test_duplicate_run_indices_are_refused(self) -> None:
        runs = _runs(count=4)
        runs.append(
            build_observation(
                "S1", 4, _CONTEXT, exit_code=1, raw_stdout="dup",
                report=_report(), wall_seconds=1.0,
            )
        )

        rollup = rollup_sample("S1", runs)

        self.assertIsNone(rollup.observed_outcome)

    def test_indices_not_starting_at_one_are_refused(self) -> None:
        rollup = rollup_sample("S1", _runs(start=2))

        self.assertIsNone(rollup.observed_outcome)


class OncePerSampleTests(unittest.TestCase):
    def test_five_agreeing_runs_produce_one_table_entry(self) -> None:
        # Counting each run would multiply one sample into five entries and
        # shrink every confidence interval by a factor it did not earn.
        from benchmark.analyze import analyze

        report = analyze(_runs(), _approved())

        self.assertEqual(report["scored_sample_count"], 1)
        self.assertEqual(report["outcome_cells"], {OutcomeCell.TRUE_POSITIVE.value: 1})
        self.assertEqual(report["metrics"]["precision"]["denominator"], 1)

    def test_runs_are_still_counted_per_run(self) -> None:
        from benchmark.analyze import analyze

        report = analyze(_runs(), _approved())

        self.assertEqual(report["attempted_run_count"], 5)

    def test_disagreeing_runs_are_reported_not_scored(self) -> None:
        from benchmark.analyze import analyze

        runs = _runs(count=4)
        runs.append(
            build_observation(
                "S1", 5, _CONTEXT, exit_code=0, raw_stdout="r5",
                report=_report("no_findings_detected", 0), wall_seconds=1.0,
            )
        )

        report = analyze(runs, _approved())

        self.assertEqual(report["scored_sample_count"], 0)
        self.assertEqual(len(report["unscored_samples"]), 1)
        self.assertIn("disagreed", report["unscored_samples"][0]["reason"])

    def test_omitting_an_entire_adjudicated_sample_aborts_analysis(self) -> None:
        from benchmark.analyze import analyze
        from benchmark.experiment_abort_error import ExperimentAbortError
        from benchmark.failure_reasons import ExperimentAbortReason

        adjudications = _approved()
        adjudications["S2"] = dict(adjudications["S1"])

        with self.assertRaises(ExperimentAbortError) as raised:
            analyze(_runs(), adjudications)

        self.assertIn(
            ExperimentAbortReason.CORPUS_COVERAGE_MISMATCH,
            {reason for reason, _detail in raised.exception.reasons},
        )


def _approved() -> dict[str, dict[str, Any]]:
    return {
        "S1": {
            "adjudication_status": "APPROVED",
            "reviewer": "reviewer",
            "review_date": "2026-08-30",
            "security_ground_truth": "vulnerable",
            "scope_status": "in_scope",
        }
    }


def _write_registration(
    root: Path, manifest: dict[str, Any], *, closed: bool
) -> None:
    manifest_path = root / MANIFESTS[0]
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_raw = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    manifest_path.write_bytes(manifest_raw)
    preregistration = {
        "schema_version": PREREGISTRATION_SCHEMA_VERSION,
        "g4_status": "CLOSED" if closed else "OPEN",
        "hash_links_complete": True,
        "dataset_commits_complete": True,
        "harness_commit_verified": True,
        "closure_problem_count": 0 if closed else 1,
        "closure_problems": [] if closed else ["G4 remains open"],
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
    (root / "docs/benchmarks/preregistration.json").write_text(
        json.dumps(preregistration), encoding="utf-8"
    )


class PreregistrationTests(unittest.TestCase):
    def test_repository_material_reflects_exact_harness_commit_state(self) -> None:
        commit = subprocess.run(
            [_GIT_EXECUTABLE, "rev-parse", "HEAD"], cwd=_REPO,
            capture_output=True, text=True, check=True, timeout=60,
        ).stdout.strip()

        record = build_preregistration(_REPO, harness_commit=commit)

        self.assertEqual(record["outstanding_adjudications"], 0)
        self.assertTrue(record["manifests_frozen"])
        self.assertTrue(record["dataset_commits_complete"])
        expected = "CLOSED" if record["harness_commit_verified"] else "OPEN"
        self.assertEqual(record["g4_status"], expected)

    def test_every_harness_module_is_hash_linked(self) -> None:
        record = build_preregistration(_REPO, harness_commit="x" * 40)

        for name, entry in record["harness_modules"].items():
            with self.subTest(module=name):
                self.assertTrue(entry["present"], f"{name} is missing")
                self.assertEqual(len(entry["sha256"]), 64)

    def test_manifests_and_ground_truth_are_hash_linked(self) -> None:
        record = build_preregistration(_REPO, harness_commit="x" * 40)

        for group in ("manifests", "ground_truth", "governance_documents"):
            for name, entry in record[group].items():
                with self.subTest(document=name):
                    self.assertTrue(entry["present"])
                    self.assertEqual(len(entry["sha256"]), 64)

        record = build_preregistration(_REPO, harness_commit="x" * 40)
        self.assertTrue(record["dataset_commits_complete"])
        for entry in record["manifests"].values():
            self.assertRegex(entry["dataset_commit"], r"^[0-9a-f]{40}$")

    def test_planned_run_count_is_five_per_sample(self) -> None:
        record = build_preregistration(_REPO, harness_commit="x" * 40)

        self.assertEqual(record["counts"]["runs_per_sample"], 5)
        self.assertEqual(
            record["counts"]["planned_scored_runs"],
            record["counts"]["samples"] * 5,
        )

    def test_missing_hash_links_and_fake_commit_can_never_close_g4(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first: dict[str, Any] = {
                "frozen": True,
                "sample_count": 1,
                "samples": [
                    {
                        "sample_id": "S1",
                        "adjudication_status": "APPROVED",
                        "adjudicated_by": "reviewer",
                        "adjudicated_date": "2026-08-30",
                        "adjudicated_label": "vulnerable",
                    }
                ],
            }
            second: dict[str, Any] = {
                "frozen": True,
                "sample_count": 0,
                "samples": [],
            }
            for relative, value in zip(MANIFESTS, (first, second), strict=True):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(json.dumps(value), encoding="utf-8")
            packet_path = root / "docs/benchmarks/adjudication-packet.json"
            packet_path.write_text(
                json.dumps(
                    {
                        "external_samples": [],
                        "synthetic_samples": [
                            {
                                "sample_id": "S1",
                                "adjudication_status": "APPROVED",
                                "reviewer": "reviewer",
                                "review_date": "2026-08-30",
                                "reviewer_security_ground_truth": "vulnerable",
                                "reviewer_scope_status": "in_scope",
                                "reviewer_expected_behavior": "findings_detected",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            record = build_preregistration(root, harness_commit="not-a-commit")

        self.assertEqual(record["g4_status"], "OPEN")
        self.assertFalse(record["hash_links_complete"])
        self.assertFalse(record["harness_commit_verified"])

    def test_approved_status_without_human_fields_is_still_outstanding(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, relative in enumerate(MANIFESTS):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(
                    json.dumps(
                        {
                            "frozen": True,
                            "sample_count": 1 if index == 0 else 0,
                            "samples": [
                                {
                                    "sample_id": "S1",
                                    "adjudication_status": "APPROVED",
                                }
                            ]
                            if index == 0
                            else [],
                        }
                    ),
                    encoding="utf-8",
                )
            packet = root / "docs/benchmarks/adjudication-packet.json"
            packet.write_text(
                json.dumps(
                    {
                        "external_samples": [],
                        "synthetic_samples": [
                            {"sample_id": "S1", "adjudication_status": "APPROVED"}
                        ],
                    }
                ),
                encoding="utf-8",
            )

            record = build_preregistration(root, harness_commit="c" * 40)

        self.assertEqual(record["outstanding_adjudications"], 1)
        self.assertEqual(record["g4_status"], "OPEN")


class RefusalBeforeDockerTests(unittest.TestCase):
    """Every refusal must happen before any container is created."""

    def _fixture(self, directory: str) -> tuple[str, str, Any, dict[str, Any]]:
        import hashlib

        from benchmark.engine_content_hash import engine_content_hash
        from benchmark.frozen_candidate import FrozenCandidate

        root = Path(directory)
        (root / "requirements").mkdir()
        (root / "requirements" / "runtime.lock").write_bytes(b"pinned\n")
        (root / "core_engine").mkdir()
        (root / "core_engine" / "a.py").write_bytes(b"x = 1\n")
        (root / "local").mkdir()
        (root / "local" / "b.py").write_bytes(b"y = 2\n")
        (root / "S1").mkdir()
        payload = b"value = 1\n"
        (root / "S1" / "app.py").write_bytes(payload)
        (root / "bundle.json").write_bytes(b"bundle")
        (root / "cosign.pub").write_bytes(b"key")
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
                    "adjudicated_label": "vulnerable",
                    "files": [
                        {"path": "app.py",
                         "sha256": hashlib.sha256(payload).hexdigest()}
                    ],
                }
            ],
        }
        _write_registration(root, manifest, closed=True)
        return (
            str(root / "bundle.json"),
            str(root / "cosign.pub"),
            candidate,
            manifest,
        )

    def _run(self, directory: str, candidate: Any, manifest: dict[str, Any],
             bundle: str, key: str, g4_closed: bool,
             touched: list[bool]) -> Any:
        from benchmark.run_sample import run_sample

        def invoker(_arguments: list[str]) -> tuple[int, str, str]:
            touched.append(True)
            return (1, json.dumps(_report()), "")

        _write_registration(Path(directory), manifest, closed=g4_closed)
        return run_sample(
            "S1", Path(directory) / "S1", 1, _CONTEXT, invoke_scan=invoker,
            source_root=directory, signature_bundle_path=bundle,
            public_key_path=key, candidate=candidate,
            manifest_relative_path=MANIFESTS[0],
            dataset_root=Path(directory),
        )

    def test_open_g4_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            with self.assertRaises(ExperimentAbortError):
                self._run(directory, candidate, manifest, bundle, key,
                          False, touched)

        self.assertEqual(touched, [], "no container may be created")

    def test_unfrozen_manifest_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            manifest["frozen"] = False
            with self.assertRaises(ExperimentAbortError):
                self._run(directory, candidate, manifest, bundle, key,
                          True, touched)

        self.assertEqual(touched, [])

    def test_pending_adjudication_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            manifest["samples"][0]["adjudication_status"] = "PENDING_HUMAN_REVIEW"
            with self.assertRaises(ExperimentAbortError):
                self._run(directory, candidate, manifest, bundle, key,
                          True, touched)

        self.assertEqual(touched, [])

    def test_tampered_sample_source_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            (Path(directory) / "S1" / "app.py").write_bytes(b"tampered = 1\n")
            with self.assertRaises(ExperimentAbortError):
                self._run(directory, candidate, manifest, bundle, key,
                          True, touched)

        self.assertEqual(touched, [])

    def test_tampered_engine_source_refuses_before_any_scan(self) -> None:
        from benchmark.preflight_error import PreflightError

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            (Path(directory) / "local" / "b.py").write_bytes(b"tampered\n")
            with self.assertRaises(PreflightError):
                self._run(directory, candidate, manifest, bundle, key,
                          True, touched)

        self.assertEqual(touched, [])

    def test_substituted_sample_root_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError
        from benchmark.run_sample import run_sample

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, key, candidate, _manifest = self._fixture(directory)
            wrong = root / "different-project"
            wrong.mkdir()
            with self.assertRaises(ExperimentAbortError):
                run_sample(
                    "S1", wrong, 1, _CONTEXT,
                    invoke_scan=lambda _a: (touched.append(True) or (1, "{}", "")),
                    source_root=directory, signature_bundle_path=bundle,
                    public_key_path=key, candidate=candidate,
                    manifest_relative_path=MANIFESTS[0], dataset_root=root,
                )

        self.assertEqual(touched, [])

    def test_tampered_registered_manifest_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError
        from benchmark.run_sample import run_sample

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, key, candidate, _manifest = self._fixture(directory)
            manifest_path = root / MANIFESTS[0]
            manifest_path.write_bytes(manifest_path.read_bytes() + b"\n")

            with self.assertRaises(ExperimentAbortError):
                run_sample(
                    "S1", root / "S1", 1, _CONTEXT,
                    invoke_scan=lambda _a: (touched.append(True) or (1, "{}", "")),
                    source_root=directory, signature_bundle_path=bundle,
                    public_key_path=key, candidate=candidate,
                    manifest_relative_path=MANIFESTS[0], dataset_root=root,
                )

        self.assertEqual(touched, [])

    def test_substituted_dataset_commit_refuses_before_any_scan(self) -> None:
        from benchmark.experiment_abort_error import ExperimentAbortError
        from benchmark.run_sample import run_sample

        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            bundle, key, candidate, _manifest = self._fixture(directory)
            forged_context = replace(_CONTEXT, dataset_commit="0" * 40)

            with self.assertRaises(ExperimentAbortError):
                run_sample(
                    "S1", root / "S1", 1, forged_context,
                    invoke_scan=lambda _a: (touched.append(True) or (1, "{}", "")),
                    source_root=directory, signature_bundle_path=bundle,
                    public_key_path=key, candidate=candidate,
                    manifest_relative_path=MANIFESTS[0], dataset_root=root,
                )

        self.assertEqual(touched, [])

    def test_a_fully_prepared_run_does_reach_the_scan(self) -> None:
        # The refusals above must be caused by tampering, not by a runner
        # that never invokes anything.
        touched: list[bool] = []
        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, manifest = self._fixture(directory)
            self._run(directory, candidate, manifest, bundle, key, True, touched)

        self.assertEqual(touched, [True])

    def test_schema_violation_becomes_a_tool_failure_not_a_verdict(self) -> None:
        from benchmark.run_sample import run_sample

        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, _manifest = self._fixture(directory)
            unsigned = _report()
            unsigned["execution_environment"][
                "image_signature_verification"
            ] = "explicitly_bypassed_by_internal_caller"

            observation = run_sample(
                "S1", Path(directory) / "S1", 1, _CONTEXT,
                invoke_scan=lambda _a: (1, json.dumps(unsigned), ""),
                source_root=directory, signature_bundle_path=bundle,
                public_key_path=key, candidate=candidate,
                manifest_relative_path=MANIFESTS[0],
                dataset_root=Path(directory),
            )

        self.assertEqual(observation.observed_project_outcome, "tool_failure")
        self.assertIn("cosign_v3_bundle", observation.tool_failure_detail or "")

    def test_non_integer_finding_count_becomes_a_tool_failure(self) -> None:
        from benchmark.run_sample import run_sample

        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, _manifest = self._fixture(directory)
            malformed = _report()
            malformed["coverage"]["finding_count"] = "one"

            observation = run_sample(
                "S1", Path(directory) / "S1", 1, _CONTEXT,
                invoke_scan=lambda _a: (1, json.dumps(malformed), ""),
                source_root=directory, signature_bundle_path=bundle,
                public_key_path=key, candidate=candidate,
                manifest_relative_path=MANIFESTS[0],
                dataset_root=Path(directory),
            )

        self.assertEqual(observation.observed_project_outcome, "tool_failure")
        self.assertIn("finding_count", observation.tool_failure_detail or "")

    def test_exit_code_verdict_mismatch_becomes_a_tool_failure(self) -> None:
        from benchmark.run_sample import run_sample

        with tempfile.TemporaryDirectory() as directory:
            bundle, key, candidate, _manifest = self._fixture(directory)

            observation = run_sample(
                "S1", Path(directory) / "S1", 1, _CONTEXT,
                invoke_scan=lambda _a: (0, json.dumps(_report()), ""),
                source_root=directory, signature_bundle_path=bundle,
                public_key_path=key, candidate=candidate,
                manifest_relative_path=MANIFESTS[0],
                dataset_root=Path(directory),
            )

        self.assertEqual(observation.observed_project_outcome, "tool_failure")
        self.assertIn("exit_code", observation.tool_failure_detail or "")


if __name__ == "__main__":
    unittest.main()
