"""Render the local parser diagnostic result."""

from typing import Any

from .sanitize_terminal_value import sanitize_terminal_value
from .terminal_style import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_WHITE,
    DIM,
    GREEN,
    RESET,
)


def render_doctor_report(report: dict[str, Any], use_color: bool = False) -> str:
    """Return a compact environment and parser compatibility report."""

    report = sanitize_terminal_value(report)
    parser = report["python_parser"]
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    dim = DIM if use_color else ""
    cyan = BRIGHT_CYAN if use_color else ""
    white = BRIGHT_WHITE if use_color else ""
    green = GREEN if use_color else ""
    pass_label = f"{bold}{green}[PASS]{reset}"
    divider = f"{dim}{cyan}{'-' * 72}{reset}"
    execution = report["execution_environment"]
    return "\n".join(
        [
            f"{bold}{white}SYSTEM CHECK / LOCAL RUNTIME{reset}",
            divider,
            f"  {pass_label}  {'AEGis version':<22} {report['aegis_version']}",
            f"  {pass_label}  {'Python runtime':<22} {report['python_version']}",
            (
                f"  {pass_label}  {'Registered languages':<22} "
                + ", ".join(report["registered_languages"])
            ),
            (
                f"  {pass_label}  {'Parser manifest':<22} {parser['parser_name']} "
                f"{parser['parser_version']}"
            ),
            (
                f"  {pass_label}  {'Grammar manifest':<22} {parser['grammar_name']} "
                f"{parser['grammar_version']} / ABI "
                f"{parser['grammar_abi_version']}"
            ),
            f"  {pass_label}  {'IR schema':<22} {parser['ir_schema_version']}",
            (
                f"  {pass_label}  {'Worker isolation':<22} "
                f"{execution['resource_limit_backend']}"
            ),
            divider,
            "",
            f"  {dim}SYSTEM STATUS{reset}  {bold}{green}READY{reset}",
        ]
    )
