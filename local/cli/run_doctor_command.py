"""Execute the local environment diagnostic command."""

import argparse
import json
import sys

from local.sandbox.isolation_mode import IsolationMode
from local.sandbox.run_docker_doctor import run_docker_doctor
from local.sandbox.run_isolated_doctor import run_isolated_doctor

from .exit_code import ExitCode
from .render_doctor_report import render_doctor_report
from .terminal_supports_color import terminal_supports_color
from .validate_container_signature_policy import validate_container_signature_policy


def run_doctor_command(arguments: argparse.Namespace) -> int:
    """Verify the actual parser stack and render its pinned provenance."""

    isolation = IsolationMode(arguments.isolation)
    validate_container_signature_policy(
        isolation,
        arguments.signing_key,
        arguments.signature,
        arguments.allow_unsigned_engine_image,
    )
    if isolation is IsolationMode.CONTAINER:
        report = run_docker_doctor(
            image_reference=arguments.engine_image,
            signing_key_path=arguments.signing_key,
            signature_path=arguments.signature,
        ).report
    else:
        report = run_isolated_doctor().report
    if arguments.output_format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            render_doctor_report(
                report,
                terminal_supports_color(arguments.color, sys.stdout),
            )
        )
    return int(ExitCode.SUCCESS)
