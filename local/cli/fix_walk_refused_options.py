"""Name the scan options the repair walk cannot honor."""

import argparse

from local.sandbox.constants import DEFAULT_SCAN_IMAGE
from local.sandbox.isolation_mode import IsolationMode


def fix_walk_refused_options(arguments: argparse.Namespace) -> list[str]:
    """Return each given option that would change the walk's analysis boundary.

    The walk analyzes in-process with the built-in exclusions only, as `aegis
    patch` does, so these are refused rather than silently ignored.
    """

    return [
        option
        for option, present in (
            ("--format json", arguments.output_format != "text"),
            (
                "--isolation container",
                arguments.isolation != IsolationMode.PROCESS.value,
            ),
            ("--engine-image", arguments.engine_image != DEFAULT_SCAN_IMAGE),
            ("--signing-key", arguments.signing_key is not None),
            ("--signature-bundle", arguments.signature is not None),
            ("--exclude", bool(arguments.exclude)),
            ("--changed-only", arguments.changed_only),
            ("--benchmark-evidence", arguments.benchmark_evidence),
            (
                "--experimental-project-code",
                bool(getattr(arguments, "experimental_project_code", False)),
            ),
        )
        if present
    ]
