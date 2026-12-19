"""G3: the exact cgroup memory instrument and its honest reporting.

The measurement contract's whole purpose is that a consumer can tell an exact
kernel high-water mark from a sampled observation, and an absent measurement
from a measured zero. These tests hold that line.
"""

import json
import unittest
from pathlib import Path
from unittest.mock import patch

from local.sandbox.constants import (
    MEMORY_MEASUREMENT_METHOD_CGROUP_V2,
    MEMORY_MEASUREMENT_METHOD_UNAVAILABLE,
    MEMORY_MEASUREMENT_SCHEMA_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from local.sandbox.parse_frontend_worker_response import (
    parse_frontend_worker_response,
)
from local.sandbox.read_cgroup_memory_peak import read_cgroup_memory_peak
from local.sandbox.sandbox_execution_error import SandboxExecutionError

_ENVIRONMENT = {"isolation": "docker_container"}


def _response(**overrides: object) -> str:
    envelope: dict[str, object] = {
        "protocol_version": SCAN_WORKER_PROTOCOL_VERSION,
        "status": "passed",
        "report": {"command": "scan", "coverage": {}},
        "phase_timings": [["discovery", 0.1]],
        "worker_duration_seconds": 1.0,
    }
    envelope.update(overrides)
    return json.dumps(envelope)


def _parse(raw: str):
    return parse_frontend_worker_response(
        raw, 1.0, dict(_ENVIRONMENT), expected_command="scan"
    )


class ReadCgroupMemoryPeakTests(unittest.TestCase):
    def test_reads_an_integer_byte_count(self) -> None:
        with patch.object(Path, "read_text", return_value="87429120\n"):
            self.assertEqual(read_cgroup_memory_peak(), 87429120)

    def test_missing_file_is_none_not_zero(self) -> None:
        # cgroup v1 hosts and non-Linux process isolation land here. Returning
        # 0 would be a measured claim; None is the absence of one.
        with patch.object(Path, "read_text", side_effect=FileNotFoundError):
            self.assertIsNone(read_cgroup_memory_peak())

    def test_unreadable_file_is_none(self) -> None:
        with patch.object(Path, "read_text", side_effect=PermissionError):
            self.assertIsNone(read_cgroup_memory_peak())

    def test_non_numeric_content_is_none(self) -> None:
        with patch.object(Path, "read_text", return_value="max\n"):
            self.assertIsNone(read_cgroup_memory_peak())

    def test_negative_value_is_none(self) -> None:
        with patch.object(Path, "read_text", return_value="-1\n"):
            self.assertIsNone(read_cgroup_memory_peak())


class MemoryMeasurementReportingTests(unittest.TestCase):
    def test_exact_measurement_is_labelled_exact_and_not_sampled(self) -> None:
        execution = _parse(_response(peak_memory_bytes=87429120))

        measurement = execution.report["execution_environment"]["memory_measurement"]
        self.assertEqual(
            measurement["schema_version"], MEMORY_MEASUREMENT_SCHEMA_VERSION
        )
        self.assertEqual(measurement["method"], MEMORY_MEASUREMENT_METHOD_CGROUP_V2)
        self.assertEqual(measurement["peak_memory_bytes"], 87429120)
        self.assertFalse(measurement["sampled"])
        self.assertEqual(execution.peak_memory_bytes, 87429120)

    def test_absent_measurement_is_null_and_labelled_unavailable(self) -> None:
        execution = _parse(_response(peak_memory_bytes=None))

        measurement = execution.report["execution_environment"]["memory_measurement"]
        self.assertIsNone(measurement["peak_memory_bytes"])
        self.assertEqual(
            measurement["method"], MEMORY_MEASUREMENT_METHOD_UNAVAILABLE
        )
        self.assertIsNone(execution.peak_memory_bytes)

    def test_a_measured_zero_is_not_reported_as_unavailable(self) -> None:
        # Zero is a legitimate reading; it must stay distinguishable from None.
        execution = _parse(_response(peak_memory_bytes=0))

        measurement = execution.report["execution_environment"]["memory_measurement"]
        self.assertEqual(measurement["peak_memory_bytes"], 0)
        self.assertEqual(measurement["method"], MEMORY_MEASUREMENT_METHOD_CGROUP_V2)


class FrozenV2ImageCompatibilityTests(unittest.TestCase):
    """The already-signed v2 image omits the field; it must still be accepted."""

    def test_response_without_the_field_is_accepted(self) -> None:
        execution = _parse(_response())

        self.assertIsNone(execution.peak_memory_bytes)
        measurement = execution.report["execution_environment"]["memory_measurement"]
        self.assertEqual(
            measurement["method"], MEMORY_MEASUREMENT_METHOD_UNAVAILABLE
        )

    def test_unknown_response_keys_are_still_rejected(self) -> None:
        with self.assertRaises(SandboxExecutionError):
            _parse(_response(future_unsafe_field=1))

    def test_missing_required_key_is_still_rejected(self) -> None:
        raw = json.loads(_response())
        del raw["phase_timings"]

        with self.assertRaises(SandboxExecutionError):
            _parse(json.dumps(raw))


class MalformedMeasurementTests(unittest.TestCase):
    def test_negative_peak_is_rejected(self) -> None:
        with self.assertRaises(SandboxExecutionError):
            _parse(_response(peak_memory_bytes=-1))

    def test_boolean_peak_is_rejected(self) -> None:
        with self.assertRaises(SandboxExecutionError):
            _parse(_response(peak_memory_bytes=True))

    def test_float_peak_is_rejected(self) -> None:
        with self.assertRaises(SandboxExecutionError):
            _parse(_response(peak_memory_bytes=1.5))

    def test_string_peak_is_rejected(self) -> None:
        with self.assertRaises(SandboxExecutionError):
            _parse(_response(peak_memory_bytes="87429120"))


if __name__ == "__main__":
    unittest.main()
