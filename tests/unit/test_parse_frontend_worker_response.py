"""Strict response-envelope proofs for worker protocol v2."""

import json
import unittest

from local.sandbox.constants import SCAN_WORKER_PROTOCOL_VERSION
from local.sandbox.parse_frontend_worker_response import (
    parse_frontend_worker_response,
)
from local.sandbox.sandbox_execution_error import SandboxExecutionError


def _passed_response() -> dict[str, object]:
    return {
        "phase_timings": [["discovery", 0.01]],
        "protocol_version": SCAN_WORKER_PROTOCOL_VERSION,
        "report": {"command": "scan"},
        "status": "passed",
        "worker_duration_seconds": 0.01,
    }


class ParseFrontendWorkerResponseTests(unittest.TestCase):
    def test_exact_v2_passed_envelope_is_accepted(self) -> None:
        execution = parse_frontend_worker_response(
            json.dumps(_passed_response()),
            0.02,
            {"isolation": "test"},
            expected_command="scan",
        )

        self.assertEqual(execution.report["command"], "scan")
        self.assertEqual(len(execution.phase_timings), 1)

    def test_unknown_passed_envelope_key_is_rejected(self) -> None:
        response = _passed_response()
        response["future_field"] = True

        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(response),
                0.02,
                {},
                expected_command="scan",
            )

    def test_invalid_worker_duration_is_rejected(self) -> None:
        for value in (True, -1, "0.01"):
            with self.subTest(value=value):
                response = _passed_response()
                response["worker_duration_seconds"] = value

                with self.assertRaises(SandboxExecutionError):
                    parse_frontend_worker_response(
                        json.dumps(response),
                        0.02,
                        {},
                        expected_command="scan",
                    )

    def test_string_phase_duration_is_rejected(self) -> None:
        response = _passed_response()
        response["phase_timings"] = [["discovery", "0.01"]]

        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(response),
                0.02,
                {},
                expected_command="scan",
            )

    def test_failed_envelope_and_error_object_must_be_exact(self) -> None:
        response: dict[str, object] = {
            "error": {
                "category": "internal_error",
                "details": "bounded",
                "message": "failure",
            },
            "protocol_version": SCAN_WORKER_PROTOCOL_VERSION,
            "status": "failed",
            "future_field": True,
        }

        with self.assertRaises(SandboxExecutionError):
            parse_frontend_worker_response(
                json.dumps(response),
                0.02,
                {},
                expected_command="scan",
            )

    def test_doctor_requires_no_command_and_no_phase_timings(self) -> None:
        response = _passed_response()
        response["phase_timings"] = []
        response["report"] = {"status": "passed"}

        execution = parse_frontend_worker_response(
            json.dumps(response),
            0.02,
            {},
            expected_command="doctor",
            presentation_project_root="C:/unused-doctor-placeholder",
        )

        self.assertEqual(execution.phase_timings, ())


if __name__ == "__main__":
    unittest.main()
