"""Render a classified CLI failure without a traceback."""

import json
import sys

from core_engine.exceptions import AEGisBaseException

from .exit_code import ExitCode
from .sanitize_terminal_text import sanitize_terminal_text
from .terminal_style import BOLD, BRIGHT_WHITE, DIM, RED, RESET


def render_cli_error(
    error: Exception,
    exit_code: ExitCode,
    output_format: str,
    use_color: bool = False,
) -> None:
    """Write one stable diagnostic to stderr for humans or automation."""

    if isinstance(error, AEGisBaseException):
        message = error.message
        details = error.details
    else:
        message = "AEGis encountered an unexpected internal failure."
        details = f"{type(error).__name__}: {error}"
    category = exit_code.name.lower()
    if output_format == "json":
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error": {
                        "category": category,
                        "message": message,
                        "details": details,
                    },
                    "exit_code": int(exit_code),
                },
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
            ),
            file=sys.stderr,
        )
        return
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    dim = DIM if use_color else ""
    red = RED if use_color else ""
    white = BRIGHT_WHITE if use_color else ""
    safe_category = sanitize_terminal_text(category)
    safe_message = sanitize_terminal_text(message)
    safe_details = sanitize_terminal_text(details)
    print(f"{bold}{white}EXECUTION FAILURE{reset}", file=sys.stderr)
    print(f"{dim}{'-' * 72}{reset}", file=sys.stderr)
    print(f"  {bold}{red}[FAIL]{reset}  {safe_category}", file=sys.stderr)
    print(f"  {safe_message}", file=sys.stderr)
    if safe_details:
        print(f"  {dim}{safe_details}{reset}", file=sys.stderr)
