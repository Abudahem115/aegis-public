"""Execute a bounded layer-inspection command."""

import argparse
import json
import sys

from core_engine.parsers import LanguageId
from local.sandbox.isolation_mode import IsolationMode
from local.sandbox.run_docker_frontend import run_docker_frontend
from local.sandbox.run_isolated_frontend import run_isolated_frontend

from .exit_code import ExitCode
from .pipeline_stage import PipelineStage
from .render_text_report import render_text_report
from .terminal_supports_color import terminal_supports_color
from .validate_container_signature_policy import validate_container_signature_policy


def run_inspect_command(arguments: argparse.Namespace) -> int:
    """Stop at the selected boundary and expose bounded structural facts."""

    isolation = IsolationMode(arguments.isolation)
    validate_container_signature_policy(
        isolation,
        arguments.signing_key,
        arguments.signature,
        arguments.allow_unsigned_engine_image,
    )
    if isolation is IsolationMode.CONTAINER:
        execution = run_docker_frontend(
            arguments.project,
            LanguageId(arguments.language),
            PipelineStage(arguments.stage),
            "inspect",
            arguments.limit,
            image_reference=arguments.engine_image,
            signing_key_path=arguments.signing_key,
            signature_path=arguments.signature,
        )
    else:
        execution = run_isolated_frontend(
            arguments.project,
            LanguageId(arguments.language),
            PipelineStage(arguments.stage),
            "inspect",
            arguments.limit,
        )
    report = execution.report
    if arguments.output_format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            render_text_report(
                report,
                terminal_supports_color(arguments.color, sys.stdout),
            )
        )
    return int(ExitCode.SUCCESS)
