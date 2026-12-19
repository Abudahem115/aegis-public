"""Render projected finding rows as a compact table with source context."""

from typing import Any

from .cwe_display_name import cwe_display_name
from .finding_source_line import finding_source_line
from .sanitize_terminal_value import sanitize_terminal_value
from .walk_terminal_style import WalkTerminalStyle


def render_findings_table(
    rows: list[dict[str, Any]],
    use_color: bool,
    repair_available: list[bool] | None = None,
    project_root: str | None = None,
) -> list[str]:
    """Return the table lines under a FINDINGS heading the caller prints.

    File, line, CWE and name come first. The repair walk adds its proposal
    status only when it has actually evaluated the finding. Code is read from the
    project only when its hash matches the analyzed snapshot, so a changed file
    cannot be mistaken for the vulnerable line. JSON carries no source text.
    """

    style = WalkTerminalStyle.for_terminal(use_color)
    reset, bold, dim = style.reset, style.bold, style.dim
    shown = [sanitize_terminal_value(row) for row in rows]
    paths = [str(row["sink"]["path"]) for row in shown]
    line_numbers = [str(row["sink"]["line"]) for row in shown]
    names = [cwe_display_name(str(row["cwe_id"])) or "-" for row in shown]
    number_width = len(str(len(shown)))
    path_width = max([len("PATH"), *(len(value) for value in paths)])
    line_width = max([len("LINE"), *(len(value) for value in line_numbers)])
    cwe_width = max([len("CWE"), *(len(str(row["cwe_id"])) for row in shown)])
    name_width = max([len("VULNERABILITY"), *(len(value) for value in names)])
    name_header = (
        f"{'VULNERABILITY':<{name_width}}"
        if repair_available is not None
        else "VULNERABILITY"
    )

    lines = [
        f"  {bold}{'#':>{number_width}}  {'PATH':<{path_width}}  {'LINE':>{line_width}}  "
        f"{'CWE':<{cwe_width}}  {name_header}"
        f"{'  REPAIR' if repair_available is not None else ''}{reset}"
    ]
    for index, row in enumerate(shown):
        display_name = (
            f"{names[index]:<{name_width}}"
            if repair_available is not None
            else names[index]
        )
        summary = (
            f"  {index + 1:>{number_width}}  "
            f"{style.cyan}{paths[index]:<{path_width}}{reset}  "
            f"{line_numbers[index]:>{line_width}}  "
            f"{bold}{style.red}{row['cwe_id']!s:<{cwe_width}}{reset}  "
            f"{display_name}"
        )
        if repair_available is not None:
            availability = (
                f"{style.green}yes{reset}"
                if repair_available[index]
                else f"{style.yellow}no{reset}"
            )
            summary += f"  {availability}"
        lines.append(summary)
    lines.append(style.divider)
    for index, row in enumerate(shown):
        code_line = finding_source_line(row, project_root)
        source = row["source"]
        flow = (
            f"{'.'.join(source['target_path'])} -> "
            f"{'.'.join(row['sink']['target_path'])}"
        )
        detail = (
            f"from {source['path']}:{source['line']}:{source['column']}   "
            f"{row['rule_id']}"
        )
        if row["neutralization_outcome"] != "not_present":
            detail += f"   neutralization: {row['neutralization_outcome']}"
        prefix = f"  {index + 1:>{number_width}}  "
        if code_line is not None:
            lines.append(f"{prefix}{dim}CODE{reset}  {code_line}")
        lines.extend(
            [
                f"{prefix}{dim}FLOW{reset}  {flow}",
                f"{' ' * len(prefix)}{dim}FROM  {detail}{reset}",
            ]
        )
    return lines
