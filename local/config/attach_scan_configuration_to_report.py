"""Bind resolved configuration provenance to a completed scan report."""

from typing import Any, cast

from local.cli.constants import CLI_REPORT_SCHEMA_VERSION_V5
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .resolved_scan_configuration import ResolvedScanConfiguration
from .resolved_scan_configuration_to_dict import resolved_scan_configuration_to_dict


def attach_scan_configuration_to_report(
    report: dict[str, Any],
    resolved: ResolvedScanConfiguration,
) -> dict[str, Any]:
    """Return v5 only after cross-checking executed language and resource limits."""

    raw_project = report.get("project")
    raw_environment = report.get("execution_environment")
    if not isinstance(raw_project, dict) or not isinstance(raw_environment, dict):
        raise SandboxExecutionError(
            "The scan report omitted configuration cross-check evidence."
        )
    project = cast(dict[str, object], raw_project)
    environment = cast(dict[str, object], raw_environment)
    configuration = resolved.project_configuration
    expected_limits = {
        "wall_timeout_seconds": configuration.wall_timeout_seconds,
        "memory_limit_bytes": configuration.memory_limit_bytes,
        "cpu_limit_seconds": configuration.cpu_limit_seconds,
    }
    if project.get("language") != resolved.language_id.value or any(
        environment.get(key) != value for key, value in expected_limits.items()
    ):
        raise SandboxExecutionError(
            "Executed scan settings differ from resolved project configuration."
        )
    trusted_report = dict(report)
    trusted_environment = dict(environment)
    trusted_environment["project_configuration"] = (
        resolved_scan_configuration_to_dict(resolved)
    )
    trusted_report["execution_environment"] = trusted_environment
    trusted_report["schema_version"] = CLI_REPORT_SCHEMA_VERSION_V5
    return trusted_report
