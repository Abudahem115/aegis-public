"""Render one safely initialized project-configuration report."""

from typing import Any

from .sanitize_terminal_value import sanitize_terminal_value


def render_init_report(report: dict[str, Any]) -> str:
    """Return compact text without exposing terminal controls from project paths."""

    safe = sanitize_terminal_value(report)
    configuration = safe["configuration"]
    limits = configuration["limits"]
    return "\n".join(
        (
            "PROJECT CONFIGURATION",
            "-" * 72,
            f"  [CREATED]  {configuration['path']}",
            f"  SCHEMA     {configuration['schema_version']}",
            f"  LANGUAGE   {configuration['language']['effective']}",
            (
                f"  LIMITS     {limits['wall_timeout_seconds']:.0f}s wall  |  "
                f"{limits['memory_limit_bytes']} bytes memory  |  "
                f"{limits['cpu_limit_seconds']}s CPU"
            ),
            "  POLICY     repository settings cannot weaken isolation or rules",
        )
    )
