"""Top-level process boundary for the local AEGis CLI."""

import sys
from collections.abc import Sequence

from core_engine.exceptions import (
    LinkerError,
    ParserError,
    PatcherError,
    ValidationError,
)
from local.config.project_configuration_error import ProjectConfigurationError
from local.docker.local_docker_error import LocalDockerError
from local.git.git_capture_error import GitCaptureError
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .build_argument_parser import build_argument_parser
from .exit_code import ExitCode
from .render_cli_error import render_cli_error
from .terminal_supports_color import terminal_supports_color


def main(argv: Sequence[str] | None = None) -> int:
    """Parse one command, classify engine failures, and return a stable exit code."""

    parser = build_argument_parser()
    arguments = parser.parse_args(argv)
    if not hasattr(arguments, "command_handler"):
        build_argument_parser(
            landing=True,
            use_color=terminal_supports_color(arguments.color, sys.stdout),
        ).print_help()
        return int(ExitCode.SUCCESS)
    try:
        return int(arguments.command_handler(arguments))
    except Exception as error:  # noqa: BLE001 - stable top-level process boundary
        if isinstance(error, ValidationError):
            exit_code = ExitCode.VALIDATION_ERROR
        elif isinstance(error, LinkerError):
            exit_code = ExitCode.LINKER_ERROR
        elif isinstance(error, ParserError):
            exit_code = ExitCode.PARSER_ERROR
        elif isinstance(error, PatcherError):
            exit_code = ExitCode.PATCH_ERROR
        elif isinstance(error, (LocalDockerError, SandboxExecutionError)):
            exit_code = ExitCode.SANDBOX_ERROR
        elif isinstance(error, ProjectConfigurationError):
            exit_code = ExitCode.CONFIGURATION_ERROR
        elif isinstance(error, GitCaptureError):
            exit_code = ExitCode.GIT_CAPTURE_ERROR
        else:
            exit_code = ExitCode.INTERNAL_ERROR
        render_cli_error(
            error,
            exit_code,
            getattr(arguments, "output_format", "text"),
            terminal_supports_color(
                getattr(arguments, "color", "auto"),
                sys.stderr,
            ),
        )
        return int(exit_code)
