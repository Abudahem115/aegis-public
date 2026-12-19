"""Create one versioned root-local project configuration."""

import argparse
import json

from local.config import (
    PROJECT_CONFIGURATION_REPORT_SCHEMA_VERSION,
    ResolvedScanConfiguration,
    create_project_configuration,
    resolved_scan_configuration_to_dict,
)

from .exit_code import ExitCode
from .render_init_report import render_init_report


def run_init_command(arguments: argparse.Namespace) -> int:
    """Create aegis.toml exclusively and emit deterministic provenance."""

    configuration = create_project_configuration(arguments.project)
    resolved = ResolvedScanConfiguration(
        configuration,
        configuration.language_id,
        configuration.source.value,
    )
    report = {
        "schema_version": PROJECT_CONFIGURATION_REPORT_SCHEMA_VERSION,
        "status": "created",
        "configuration": resolved_scan_configuration_to_dict(resolved),
    }
    if arguments.output_format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(render_init_report(report))
    return int(ExitCode.SUCCESS)
