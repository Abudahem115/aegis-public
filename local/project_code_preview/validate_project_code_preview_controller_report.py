"""Validate the decorated CLI report separately from the raw worker schema."""

from typing import Any, cast

from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .constants import (
    PROJECT_CODE_PREVIEW_REPORT_SCHEMA,
    PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA,
)
from .validate_project_code_preview_report import validate_project_code_preview_report


def validate_project_code_preview_controller_report(value: object) -> None:
    """Check controller-owned provenance, then replay the raw report validator."""

    if type(value) is not dict:
        raise SandboxExecutionError("Project-code controller report must be an object.")
    report = cast(dict[str, Any], value)
    if report.get("schema_version") != PROJECT_CODE_PREVIEW_REPORT_SCHEMA:
        raise SandboxExecutionError("Project-code controller report schema is invalid.")
    environment = report.get("execution_environment")
    if type(environment) is not dict:
        raise SandboxExecutionError(
            "Project-code controller execution provenance is missing."
        )
    environment = cast(dict[str, Any], environment)
    expected_environment_keys = {
        "isolation",
        "wall_timeout_seconds",
        "memory_limit_bytes",
        "cpu_limit_seconds",
        "hard_resource_limits",
        "resource_limit_backend",
        "filesystem_mode",
        "network_mode",
        "memory_measurement",
        "project_configuration",
        "scan_scope",
    }
    if (
        set(environment) != expected_environment_keys
        or environment["isolation"] != "worker_process"
        or environment["scan_scope"] != {"mode": "full_project"}
        or type(environment["project_configuration"]) is not dict
    ):
        raise SandboxExecutionError(
            "Project-code controller execution provenance is invalid."
        )
    raw = dict(report)
    raw.pop("execution_environment")
    raw["schema_version"] = PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA
    validate_project_code_preview_report(raw)
