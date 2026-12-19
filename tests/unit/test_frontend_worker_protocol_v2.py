"""Process-level rejection proofs for incompatible worker-v2 requests."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

from local.sandbox.constants import (
    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)


def _run_worker(request: dict[str, object]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # nosec B603 - fixed trusted test module
        [sys.executable, "-P", "-m", "local.sandbox.worker"],
        cwd=Path(__file__).resolve().parents[2],
        input=json.dumps(request),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=15.0,
        check=False,
    )


def _doctor_request() -> dict[str, object]:
    return {
        "changed_relative_paths": None,
        "command": "doctor",
        "cpu_limit_seconds": 60,
        "detail_limit": 0,
        "excluded_dirs": [],
        "language_id": "python",
        "memory_limit_bytes": 1_073_741_824,
        "parse_cache_root": str(Path.cwd() / ".test-cache"),
        "project_path": "",
        "protocol_version": SCAN_WORKER_PROTOCOL_VERSION,
        "stop_after": "validation",
    }


class FrontendWorkerProtocolV2Tests(unittest.TestCase):
    def test_exact_v2_request_is_accepted(self) -> None:
        completed = _run_worker(_doctor_request())

        self.assertEqual(completed.returncode, 0, completed.stderr)
        response = json.loads(completed.stdout)
        self.assertEqual(response["protocol_version"], SCAN_WORKER_PROTOCOL_VERSION)
        self.assertEqual(response["status"], "passed")

    def test_v1_request_is_rejected_before_analysis(self) -> None:
        request = _doctor_request()
        request["protocol_version"] = "aegis.frontend-worker/1.0.0"

        completed = _run_worker(request)

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")

    def test_unknown_request_key_is_rejected_instead_of_ignored(self) -> None:
        request = _doctor_request()
        request["future_unsafe_option"] = True

        completed = _run_worker(request)

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")

    def test_malformed_scalar_fields_are_rejected_before_analysis(self) -> None:
        malformed_values: tuple[tuple[str, object], ...] = (
            ("command", "future-command"),
            ("cpu_limit_seconds", True),
            ("detail_limit", -1),
            ("language_id", 1),
            ("memory_limit_bytes", 0),
            ("parse_cache_root", ""),
            ("project_path", "bad\x00path"),
            ("stop_after", 1),
        )

        for field, value in malformed_values:
            with self.subTest(field=field, value=value):
                request = _doctor_request()
                request[field] = value

                completed = _run_worker(request)

                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(completed.stdout, "")


class BenchmarkEvidenceProtocolV3Tests(unittest.TestCase):
    """v3 is additive; v2 stays exactly as the frozen container image expects."""

    def test_v2_request_must_not_carry_the_v3_key(self) -> None:
        request = _doctor_request()
        request["benchmark_evidence"] = False

        completed = _run_worker(request)

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")

    def test_v3_request_without_the_key_is_rejected(self) -> None:
        request = _doctor_request()
        request["protocol_version"] = BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION

        completed = _run_worker(request)

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")

    def test_v3_key_must_be_exactly_true(self) -> None:
        for value in (False, "true", 1, None):
            with self.subTest(value=value):
                request = _doctor_request()
                request["protocol_version"] = (
                    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
                )
                request["benchmark_evidence"] = value

                completed = _run_worker(request)

                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(completed.stdout, "")

    def test_doctor_never_returns_passed_for_an_evidence_request(self) -> None:
        # doctor never runs the pipeline, so it has no evidence to give.
        # Returning "passed" with the requested block silently absent would
        # be the worst outcome: a caller could not tell it was dropped.
        for command in ("doctor", "inspect"):
            with self.subTest(command=command):
                request = _doctor_request()
                request["command"] = command
                request["protocol_version"] = (
                    BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
                )
                request["benchmark_evidence"] = True
                if command != "doctor":
                    request["project_path"] = str(Path.cwd())

                completed = _run_worker(request)

                self.assertNotEqual(completed.returncode, 0)
                self.assertEqual(completed.stdout, "")

    def test_unknown_key_is_still_rejected_under_v3(self) -> None:
        request = _doctor_request()
        request["protocol_version"] = BENCHMARK_EVIDENCE_WORKER_PROTOCOL_VERSION
        request["benchmark_evidence"] = True
        request["future_unsafe_option"] = True

        completed = _run_worker(request)

        self.assertNotEqual(completed.returncode, 0)
        self.assertEqual(completed.stdout, "")


if __name__ == "__main__":
    unittest.main()
