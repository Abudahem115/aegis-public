"""Validate the bounded response shared by process and Docker controllers."""

import json
import math
from typing import Any, cast

from core_engine.exceptions import LinkerError, ParserError, ValidationError
from local.cli.scan_phase import ScanPhase
from local.cli.scan_phase_timing import ScanPhaseTiming
from local.project_code_preview.constants import (
    PROJECT_CODE_PREVIEW_CONTROLLER_REPORT_SCHEMA,
    PROJECT_CODE_PREVIEW_PROTOCOL,
)

from .constants import (
    MAX_WORKER_RESPONSE_BYTES,
    MEMORY_MEASUREMENT_METHOD_CGROUP_V2,
    MEMORY_MEASUREMENT_METHOD_UNAVAILABLE,
    MEMORY_MEASUREMENT_SCHEMA_VERSION,
    SCAN_WORKER_PROTOCOL_VERSION,
)
from .isolated_execution import IsolatedExecution
from .sandbox_execution_error import SandboxExecutionError


def parse_frontend_worker_response(
    stdout: str,
    total_duration_seconds: float,
    execution_environment: dict[str, Any],
    *,
    expected_command: str,
    presentation_project_root: str | None = None,
    expected_project_code_preview: bool = False,
) -> IsolatedExecution:
    """Return trusted presentation data or reject the complete response."""

    if type(expected_project_code_preview) is not bool:
        raise SandboxExecutionError(
            "Project-code preview response selection must be boolean."
        )
    expected_protocol = (
        PROJECT_CODE_PREVIEW_PROTOCOL
        if expected_project_code_preview
        else SCAN_WORKER_PROTOCOL_VERSION
    )
    encoded_stdout = stdout.encode("utf-8")
    if len(encoded_stdout) > MAX_WORKER_RESPONSE_BYTES:
        raise SandboxExecutionError(
            "The isolated worker returned an oversized response.",
            f"Limit: {MAX_WORKER_RESPONSE_BYTES} bytes.",
        )
    if not math.isfinite(total_duration_seconds) or total_duration_seconds < 0:
        raise SandboxExecutionError(
            "The isolated worker duration violated its response contract."
        )
    try:
        decoded_response: object = json.loads(stdout)
    except json.JSONDecodeError as error:
        raise SandboxExecutionError(
            "The isolated worker returned an invalid response.",
            f"Protocol decode failed at character {error.pos}.",
        ) from error
    if not isinstance(decoded_response, dict):
        raise SandboxExecutionError(
            "The isolated worker violated its response contract.",
            "The response root must be an object.",
        )
    response = cast("dict[str, object]", decoded_response)
    if response.get("protocol_version") != expected_protocol:
        raise SandboxExecutionError(
            "The isolated worker used an incompatible response protocol."
        )
    if response.get("status") == "failed":
        if set(response) != {"error", "protocol_version", "status"}:
            raise SandboxExecutionError(
                "The isolated worker violated its failure contract."
            )
        decoded_worker_error = response.get("error")
        if not isinstance(decoded_worker_error, dict):
            raise SandboxExecutionError(
                "The isolated worker violated its failure contract."
            )
        worker_error = cast("dict[str, object]", decoded_worker_error)
        if set(worker_error) != {"category", "details", "message"}:
            raise SandboxExecutionError(
                "The isolated worker violated its failure contract."
            )
        category = worker_error.get("category")
        message = worker_error.get("message")
        details = worker_error.get("details")
        if (
            not isinstance(category, str)
            or not isinstance(message, str)
            or not isinstance(details, str)
        ):
            raise SandboxExecutionError(
                "The isolated worker violated its failure contract."
            )
        if category == "validation_error":
            raise ValidationError(message, details)
        if category == "linker_error":
            raise LinkerError(message, details)
        if category == "parser_error":
            raise ParserError(message, details)
        raise SandboxExecutionError(message, details)
    required_response_keys = {
        "phase_timings",
        "protocol_version",
        "report",
        "status",
        "worker_duration_seconds",
    }
    # peak_memory_bytes is optional, and deliberately so: the already-signed
    # v2 image predates it and omits it. Requiring it would make this
    # controller reject that image's responses outright. Unknown keys are
    # still rejected, so this widens the contract by exactly one named field.
    if response.get("status") != "passed" or not required_response_keys <= set(
        response
    ) or set(response) - required_response_keys - {"peak_memory_bytes"}:
        raise SandboxExecutionError(
            "The isolated worker violated its response contract.",
            "An exact passed-response envelope was required.",
        )
    decoded_report = response["report"]
    decoded_timings = response["phase_timings"]
    decoded_worker_duration = response["worker_duration_seconds"]
    if not isinstance(decoded_report, dict):
        raise SandboxExecutionError(
            "The isolated worker violated its response contract.",
            "A passed response with a report object was required.",
        )
    if (
        isinstance(decoded_worker_duration, bool)
        or not isinstance(decoded_worker_duration, (int, float))
        or not math.isfinite(float(decoded_worker_duration))
        or float(decoded_worker_duration) < 0
    ):
        raise SandboxExecutionError(
            "The isolated worker returned an invalid worker duration."
        )
    decoded_peak_memory = response.get("peak_memory_bytes")
    if decoded_peak_memory is not None and (
        isinstance(decoded_peak_memory, bool)
        or not isinstance(decoded_peak_memory, int)
        or decoded_peak_memory < 0
    ):
        raise SandboxExecutionError(
            "The isolated worker returned an invalid peak memory measurement."
        )
    peak_memory_bytes: int | None = decoded_peak_memory
    report = cast("dict[str, Any]", decoded_report)
    if expected_project_code_preview:
        from local.project_code_preview.validate_project_code_preview_report import (
            validate_project_code_preview_report,
        )

        validate_project_code_preview_report(report)
    report_command = report.get("command")
    if (
        (expected_command == "doctor" and report_command is not None)
        or (expected_command != "doctor" and report_command != expected_command)
    ):
        raise SandboxExecutionError(
            "The isolated worker returned a report for the wrong command."
        )
    if not isinstance(decoded_timings, list):
        raise SandboxExecutionError(
            "The isolated worker returned invalid phase timings."
        )
    raw_timings = cast(list[object], decoded_timings)
    timings: list[ScanPhaseTiming] = []
    seen_phases: set[ScanPhase] = set()
    last_phase_index = -1
    ordered_phases = tuple(ScanPhase)
    for item in raw_timings:
        if not isinstance(item, list):
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            )
        timing_values = cast(list[object], item)
        if len(timing_values) != 2:
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            )
        phase_value = timing_values[0]
        duration_value = timing_values[1]
        if not isinstance(phase_value, str) or isinstance(duration_value, bool):
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            )
        if not isinstance(duration_value, (int, float)):
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            )
        try:
            phase = ScanPhase(phase_value)
            duration = float(duration_value)
        except (TypeError, ValueError) as error:
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            ) from error
        phase_index = ordered_phases.index(phase)
        if (
            phase in seen_phases
            or phase_index <= last_phase_index
            or not math.isfinite(duration)
            or duration < 0
        ):
            raise SandboxExecutionError(
                "The isolated worker returned invalid phase timings."
            )
        seen_phases.add(phase)
        last_phase_index = phase_index
        timings.append(ScanPhaseTiming(phase, duration))
    if (expected_command == "doctor" and timings) or (
        expected_command != "doctor" and not timings
    ):
        raise SandboxExecutionError(
            "The isolated worker returned incomplete phase timings."
        )
    if expected_project_code_preview and seen_phases != set(ScanPhase):
        raise SandboxExecutionError(
            "The project-code preview omitted mandatory full-scan phase timings."
        )
    trusted_report = dict(report)
    if presentation_project_root is not None and expected_command != "doctor":
        decoded_project = trusted_report.get("project")
        if not isinstance(decoded_project, dict):
            raise SandboxExecutionError(
                "The isolated worker returned invalid project provenance."
            )
        project = cast(dict[str, Any], decoded_project)
        trusted_project = dict(project)
        trusted_project["root"] = presentation_project_root
        trusted_report["project"] = trusted_project
    environment = dict(execution_environment)
    # An absent measurement is reported as absent, never as zero, and the
    # method is recorded beside the value so an exact kernel high-water mark
    # can never be mistaken for a sampled observation.
    environment["memory_measurement"] = {
        "schema_version": MEMORY_MEASUREMENT_SCHEMA_VERSION,
        "method": (
            MEMORY_MEASUREMENT_METHOD_UNAVAILABLE
            if peak_memory_bytes is None
            else MEMORY_MEASUREMENT_METHOD_CGROUP_V2
        ),
        "peak_memory_bytes": peak_memory_bytes,
        "sampled": False,
    }
    trusted_report["execution_environment"] = environment
    if expected_project_code_preview:
        # A raw worker report and a controller-decorated CLI report are distinct
        # contracts.  The latter gains trusted execution provenance here.
        trusted_report["schema_version"] = (
            PROJECT_CODE_PREVIEW_CONTROLLER_REPORT_SCHEMA
        )
    return IsolatedExecution(
        trusted_report,
        tuple(timings),
        total_duration_seconds,
        peak_memory_bytes,
    )
