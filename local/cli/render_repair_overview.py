"""Concise in-process recheck shown after an interactive scan offers repair."""

import textwrap
from collections import Counter

from .derive_security_verdict import derive_security_verdict
from .frontend_result import FrontendResult
from .rule_policy import RulePolicy
from .sanitize_terminal_value import sanitize_terminal_value
from .security_verdict_label import security_verdict_label
from .walk_terminal_style import WalkTerminalStyle


def render_repair_overview(
    result: FrontendResult, rule_policy: RulePolicy, use_color: bool = False
) -> str:
    """Restate the repair baseline without repeating the full scan transcript."""

    style = WalkTerminalStyle.for_terminal(use_color)
    reset, bold, dim = style.reset, style.bold, style.dim
    verdict = derive_security_verdict(result.verification_result)
    verification = result.verification_result
    gaps = (
        [gap for family in verification.family_coverage_results for gap in family.gaps]
        if verification is not None
        else []
    )
    completeness = verdict.completeness.value if verdict.completeness else "not available"
    coverage_color = style.green if completeness == "complete" else style.yellow
    policy_label = (
        rule_policy.value
        if rule_policy is RulePolicy.REVIEWED
        else f"{rule_policy.value} (experimental rules enabled)"
    )
    lines = [
        f"{bold}{style.white}SCAN AND FIX / REPAIR BASELINE{reset}",
        style.divider,
        f"  {dim}PROJECT{reset}     {sanitize_terminal_value(result.project_root)}",
        f"  {dim}POLICY{reset}      {policy_label}",
        f"  {dim}EXECUTION{reset}   in-process recheck for repair proposals",
        "",
        f"  {dim}FILES{reset}       {len(result.relative_paths)}",
        f"  {dim}FINDINGS{reset}    {verdict.finding_count}",
        (
            f"  {dim}COVERAGE{reset}    {bold}{coverage_color}{completeness.upper()}{reset}  "
            f"{len(gaps)} family gaps, {verdict.limitation_count} limitations"
        ),
        "  VERDICT     "
        + security_verdict_label(
            verdict.status.value,
            bold,
            style.green,
            style.yellow,
            style.red,
            reset,
        ),
    ]
    lines.extend(
        f"    {dim}{line}{reset}"
        for line in textwrap.wrap(verdict.reason, width=66)
    )
    if gaps:
        reasons = Counter(gap.reason_code for gap in gaps)
        for reason, count in reasons.most_common(3):
            lines.append(f"      {style.yellow}!{reset} {reason}  x{count}")
        if len(reasons) > 3:
            lines.append(f"      {dim}... {len(reasons) - 3} more gap reasons{reset}")
    for warning in result.warnings[:3]:
        lines.append(f"  {style.yellow}!{reset} {sanitize_terminal_value(warning)}")
    if len(result.warnings) > 3:
        lines.append(f"  {dim}... {len(result.warnings) - 3} more warnings{reset}")
    return "\n".join(lines)
