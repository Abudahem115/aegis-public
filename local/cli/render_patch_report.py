"""Render the deterministic user-facing local patch preview."""

from typing import Any

from .sanitize_terminal_value import sanitize_terminal_value
from .terminal_style import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_MAGENTA,
    BRIGHT_WHITE,
    DIM,
    GREEN,
    RESET,
    YELLOW,
)


def render_patch_report(report: dict[str, Any], use_color: bool = False) -> str:
    """Show proposal safety state and exact selection index without hiding uncertainty."""

    report = sanitize_terminal_value(report)
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    dim = DIM if use_color else ""
    cyan = BRIGHT_CYAN if use_color else ""
    magenta = BRIGHT_MAGENTA if use_color else ""
    white = BRIGHT_WHITE if use_color else ""
    green = GREEN if use_color else ""
    yellow = YELLOW if use_color else ""
    divider = f"{dim}{cyan}{'-' * 72}{reset}"
    findings = report["findings"]
    lines = [
        f"{bold}{white}PATCH / LOCAL PROJECT{reset}",
        divider,
        f"  {dim}TARGET{reset}      {report['project']['root']}",
        f"  {dim}LANGUAGE{reset}    {cyan}{report['project']['language']}{reset}",
        f"  {dim}FINDINGS{reset}    {findings['total']}",
        "",
        f"{bold}{white}REMEDIATION PROPOSALS{reset}",
        divider,
    ]
    if not report["proposals"]:
        lines.append(f"  {dim}No deterministic proposal is available.{reset}")
    for proposal in report["proposals"]:
        status = (
            f"{green}[SECURITY VERIFIED]{reset}"
            if proposal["security_verified"]
            else (
                f"{yellow}[FINDING REMOVED, COVERAGE PARTIAL]{reset}"
                if proposal.get("coverage_partial")
                else f"{yellow}[MANUAL]{reset}"
            )
        )
        lines.extend(
            [
                (
                    f"  {bold}{proposal['index']:02}{reset}  {status}  "
                    f"{magenta}{proposal['cwe_id']}{reset}  "
                    f"{cyan}{proposal['relative_path']}:{proposal['start_line']}{reset}"
                ),
                f"      strategy  {proposal['strategy_id']}@{proposal['strategy_version']}",
                f"      state     {proposal['state']}",
                f"      replace   {proposal['replacement_source']}",
                *(
                    [f"      import    {proposal['required_import']} (added when absent)"]
                    if proposal.get("required_import")
                    else []
                ),
                f"      rationale {proposal['rationale']}",
                f"      id        {dim}{proposal['proposal_id']}{reset}",
            ]
        )
    lines.extend(
        [
            divider,
            (
                f"  {green}{report['security_verified_proposals']} security verified{reset}  "
                f"{dim}|{reset}  {len(findings['unsupported_finding_ids'])} unsupported  "
                f"{dim}|{reset}  {len(findings['deferred_finding_ids'])} deferred"
            ),
            "",
            f"{bold}{white}WRITE POLICY{reset}",
            divider,
            "  Preview never modifies the project.",
            "  Apply additionally requires passing baseline and patched Docker tests,",
            "  exact typed approval, an unchanged project, final rescan and retest.",
            "  A final failure restores the original target bytes when rollback is safe.",
        ]
    )
    return "\n".join(lines)
