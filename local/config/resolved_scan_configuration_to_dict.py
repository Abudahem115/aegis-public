"""Serialize bounded project-configuration provenance for reports."""

from typing import Any

from .resolved_scan_configuration import ResolvedScanConfiguration


def resolved_scan_configuration_to_dict(
    resolved: ResolvedScanConfiguration,
) -> dict[str, Any]:
    """Return declared/effective values without configuration source content."""

    configuration = resolved.project_configuration
    return {
        "schema_version": configuration.schema_version,
        "source": configuration.source.value,
        "path": configuration.path,
        "sha256": configuration.sha256,
        "language": {
            "declared": configuration.language_id.value,
            "effective": resolved.language_id.value,
            "source": resolved.language_source,
        },
        "limits": {
            "wall_timeout_seconds": configuration.wall_timeout_seconds,
            "memory_limit_bytes": configuration.memory_limit_bytes,
            "cpu_limit_seconds": configuration.cpu_limit_seconds,
        },
    }
