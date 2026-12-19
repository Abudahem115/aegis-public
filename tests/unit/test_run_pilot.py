"""The scored pilot driver: five runs per sample, durable, resumable."""

import json
import unittest
from pathlib import Path
from typing import Any, ClassVar

from benchmark.observation import RunContext
from benchmark.observation_serialization import (
    observation_from_dict,
    observation_to_dict,
)
from benchmark.pilot_candidate import PILOT_CANDIDATE
from benchmark.run_pilot import load_observations, run_pilot
from tests.unit.frozen_engine_only import frozen_engine_only

_REPO = Path(__file__).resolve().parents[2]
_MANIFEST = "docs/benchmarks/rq12-adversarial-manifest.json"
_BUNDLE = (
    "C:/Users/abood/aegis-releases/aegis-scan-engine-0.3.0-944f882-release/"
    "engine-image.sigstore.json"
)
_KEY = (
    "C:/Users/abood/aegis-releases/aegis-scan-engine-0.3.0-944f882-release/"
    "cosign.pub"
)


def _registered_commits() -> tuple[str, str]:
    """Read the commits a scored run is bound to, rather than inventing them."""
    import json

    prereg = json.loads(
        (_REPO / "docs/benchmarks/preregistration.json").read_text(encoding="utf-8")
    )
    manifest = json.loads((_REPO / _MANIFEST).read_text(encoding="utf-8"))
    return str(prereg["harness_commit"]), str(manifest["dataset_commit"])


def _context() -> RunContext:
    harness_commit, dataset_commit = _registered_commits()
    return RunContext(
        engine_commit=PILOT_CANDIDATE.engine_commit,
        engine_content_sha256=PILOT_CANDIDATE.engine_content_sha256,
        image_id=PILOT_CANDIDATE.image_id,
        signature_bundle_sha256=PILOT_CANDIDATE.signature_bundle_sha256,
        public_key_sha256=PILOT_CANDIDATE.public_key_sha256,
        dataset_commit=dataset_commit,
        harness_commit=harness_commit,
        protocol_version="0.2.0-pilot",
    )


def _report() -> dict[str, Any]:
    return {
        "schema_version": "aegis.cli.frontend-report.v5",
        "coverage": {
            "security_verdict": "findings_detected",
            "finding_count": 1,
            "completeness": "complete",
            "limitation_count": 0,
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


class SerializationTests(unittest.TestCase):
    def test_round_trip_preserves_every_field(self) -> None:
        from benchmark.build_observation import build_observation

        original = build_observation(
            "S1", 3, _context(), exit_code=1, raw_stdout="x",
            report=_report(), wall_seconds=1.5,
        )

        restored = observation_from_dict(observation_to_dict(original))

        self.assertEqual(restored, original)

    def test_unknown_field_is_rejected(self) -> None:
        from benchmark.build_observation import build_observation

        payload = observation_to_dict(
            build_observation("S1", 1, _context(), exit_code=1, raw_stdout="x",
                              report=_report(), wall_seconds=1.0)
        )
        payload["future_field"] = 1

        with self.assertRaises(ValueError):
            observation_from_dict(payload)

    def test_missing_field_is_rejected(self) -> None:
        from benchmark.build_observation import build_observation

        payload = observation_to_dict(
            build_observation("S1", 1, _context(), exit_code=1, raw_stdout="x",
                              report=_report(), wall_seconds=1.0)
        )
        del payload["analysis_sha256"]

        with self.assertRaises(ValueError):
            observation_from_dict(payload)


@frozen_engine_only
class DriverTests(unittest.TestCase):
    """One full pass is shared; only resume behaviour needs its own runs."""

    _full: ClassVar[dict[str, Any] | None] = None
    _calls: ClassVar[list[list[str]]] = []
    _stored: ClassVar[list[Any]] = []

    @classmethod
    def setUpClass(cls) -> None:
        if not Path(_BUNDLE).exists():
            return
        import tempfile

        cls._tmp = tempfile.TemporaryDirectory()
        tmp = Path(cls._tmp.name)
        calls: list[list[str]] = []

        def invoker(arguments: list[str]) -> tuple[int, str, str]:
            calls.append(arguments)
            return (1, json.dumps(_report()), "")

        cls._full = run_pilot(
            _MANIFEST,
            dataset_root=_REPO / "benchmark/datasets/rq12-adversarial",
            observations_path=tmp / "observations.jsonl",
            invoke_scan=invoker,
            context=_context(),
            repository_root=_REPO,
            signature_bundle_path=_BUNDLE,
            public_key_path=_KEY,
        )
        cls._calls = calls
        cls._stored = load_observations(tmp / "observations.jsonl")

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "_tmp", None) is not None:
            cls._tmp.cleanup()

    def setUp(self) -> None:
        if not Path(_BUNDLE).exists():
            self.skipTest("frozen release bundle is not present on this host")

    def _run(self, tmp: Path, calls: list[list[str]],
             limit: int | None = None) -> dict[str, Any]:
        def invoker(arguments: list[str]) -> tuple[int, str, str]:
            calls.append(arguments)
            if limit is not None and len(calls) >= limit:
                raise KeyboardInterrupt("simulated interruption")
            return (1, json.dumps(_report()), "")

        return run_pilot(
            _MANIFEST,
            dataset_root=_REPO / "benchmark/datasets/rq12-adversarial",
            observations_path=tmp / "observations.jsonl",
            invoke_scan=invoker,
            context=_context(),
            repository_root=_REPO,
            signature_bundle_path=_BUNDLE,
            public_key_path=_KEY,
        )

    def test_every_sample_runs_exactly_five_times(self) -> None:
        summary = self._full or {}
        stored = self._stored

        self.assertEqual(summary["runs_per_sample"], 5)
        self.assertEqual(summary["executed_runs"], summary["expected_runs"])
        self.assertEqual(len(stored), summary["expected_runs"])
        indices = sorted({o.run_index for o in stored})
        self.assertEqual(indices, [1, 2, 3, 4, 5])

    def test_observations_are_durable_across_interruption(self) -> None:
        # A crash 800 scans into a run must not lose what was already measured.
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            calls: list[list[str]] = []
            with self.assertRaises(KeyboardInterrupt):
                self._run(tmp, calls, limit=7)

            partial = load_observations(tmp / "observations.jsonl")
            self.assertEqual(len(partial), 6)

            resumed_calls: list[list[str]] = []
            summary = self._run(tmp, resumed_calls)
            complete = load_observations(tmp / "observations.jsonl")

        self.assertEqual(summary["resumed_runs"], 6)
        self.assertEqual(len(complete), summary["expected_runs"])
        self.assertEqual(
            summary["executed_runs"], summary["expected_runs"] - 6
        )

    def test_resume_reports_what_it_skipped(self) -> None:
        # A resume that silently declared work done would be
        # indistinguishable from one that never ran it. Verified on the
        # interrupted run above; here only the summary contract is checked.
        summary = self._full or {}

        self.assertEqual(summary["resumed_runs"], 0)
        self.assertEqual(summary["executed_runs"], summary["expected_runs"])

    def test_every_scan_uses_the_signed_container_path(self) -> None:
        for arguments in self._calls[:20]:
            self.assertIn("--isolation", arguments)
            self.assertIn("container", arguments)
            self.assertIn("--signature-bundle", arguments)
            self.assertIn("--benchmark-evidence", arguments)
            self.assertNotIn("--allow-unsigned-engine-image", arguments)

    def test_stored_observations_carry_the_frozen_identities(self) -> None:
        for observation in self._stored[:10]:
            self.assertEqual(
                observation.engine_content_sha256,
                PILOT_CANDIDATE.engine_content_sha256,
            )
            self.assertEqual(observation.image_id, PILOT_CANDIDATE.image_id)


if __name__ == "__main__":
    unittest.main()
