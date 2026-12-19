"""Render one deterministic human-readable front-end report as tables."""

import textwrap
from typing import Any, cast

from .format_elapsed_time import format_elapsed_time
from .render_findings_table import render_findings_table
from .sanitize_terminal_value import sanitize_terminal_value
from .scan_phase_timing import ScanPhaseTiming
from .security_verdict_label import security_verdict_label
from .terminal_style import (
    BOLD,
    BRIGHT_CYAN,
    BRIGHT_WHITE,
    DIM,
    GREEN,
    RED,
    RESET,
    YELLOW,
)

# Column widths of the ANALYSIS table.
STEP_WIDTH = 13
RESULT_WIDTH = 36


def render_text_report(
    report: dict[str, Any],
    use_color: bool = False,
    phase_timings: tuple[ScanPhaseTiming, ...] = (),
    total_duration_seconds: float | None = None,
) -> str:
    """Present the scan as a few small tables a reader can scan top to bottom.

    The project first, then one row per analysis step with its time when the
    scan was timed, then the verdict and what it means, then the findings, and
    the findings. Inspect keeps execution details in text; scan leaves them
    to its structured JSON report. An unavailable verdict is still denied.
    """

    report = sanitize_terminal_value(report)
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    dim = DIM if use_color else ""
    cyan = BRIGHT_CYAN if use_color else ""
    white = BRIGHT_WHITE if use_color else ""
    green = GREEN if use_color else ""
    yellow = YELLOW if use_color else ""
    red = RED if use_color else ""
    divider = f"{dim}{cyan}{'-' * 72}{reset}"
    pass_label = f"{bold}{green}[PASS]{reset}"
    coverage = report["coverage"]

    lines = [
        f"{bold}{white}AEGIS SCAN REPORT{reset}",
        divider,
        f"  {dim}PROJECT{reset}     {report['project']['root']}",
        f"  {dim}LANGUAGE{reset}    {cyan}{report['project']['language']}{reset}",
    ]
    rule_policy = coverage.get("rule_policy")
    if rule_policy is not None:
        policy_color = green if rule_policy == "reviewed" else yellow
        lines.append(f"  {dim}POLICY{reset}      {policy_color}{rule_policy}{reset}")
        if rule_policy != "reviewed":
            lines.append(
                f"              {dim}experimental rules are enabled; not the "
                f"reviewed product policy{reset}"
            )
    lines.append(
        f"  {dim}COVERAGE{reset}    through {coverage['completed_through']}"
    )

    timing_by_phase = {
        timing.phase.value: timing.duration_seconds for timing in phase_timings
    }
    timed = bool(phase_timings) and total_duration_seconds is not None
    time_header = f"  {'TIME':>9}" if timed else ""
    lines.extend(
        [
            "",
            f"{bold}{white}ANALYSIS{reset}",
            divider,
            (
                f"  {bold}#   {'STEP':<{STEP_WIDTH}}  STATUS  "
                f"{'RESULT':<{RESULT_WIDTH}}{time_header}{reset}"
            ),
        ]
    )
    rows: list[tuple[str, str]] = []
    for stage in report["stages"]:
        metrics = stage["metrics"]
        if stage["name"] == "discovery":
            summary = f"{metrics['source_files']} source files"
        elif stage["name"] == "validation":
            summary = (
                f"{metrics['snapshots']} snapshots, {metrics['source_bytes']} bytes, "
                f"{metrics['warnings']} warnings"
            )
        elif stage["name"] == "parsers":
            summary = (
                f"{metrics['modules']} modules, {metrics['definitions']} "
                f"definitions, {metrics['calls']} calls"
            )
        else:
            summary = (
                f"{metrics['edges']} edges, {metrics['resolved']} resolved, "
                f"{metrics['unresolved']} unresolved"
            )
        rows.append((str(stage["name"]), summary))
    if coverage["completed_through"] == "verification":
        rows.append(
            (
                "verification",
                f"{coverage.get('finding_count', 0)} "
                f"finding{'' if coverage.get('finding_count', 0) == 1 else 's'}, "
                f"completeness {coverage.get('completeness', 'unknown')}",
            )
        )
    for index, (name, summary) in enumerate(rows):
        elapsed = ""
        if timed and name in timing_by_phase:
            elapsed = f"  {format_elapsed_time(timing_by_phase[name])}"
        lines.append(
            f"  {index + 1:02}  {cyan}{name.upper():<{STEP_WIDTH}}{reset}  "
            f"{pass_label}  {summary:<{RESULT_WIDTH}}{elapsed}"
        )
    if timed and total_duration_seconds is not None:
        lines.extend(
            [
                divider,
                (
                    f"      {'TOTAL':<{STEP_WIDTH}}  {bold}{green}[DONE]{reset}  "
                    f"{'':<{RESULT_WIDTH}}  "
                    f"{format_elapsed_time(total_duration_seconds)}"
                ),
            ]
        )

    details = report["details"]
    if details["files"]:
        lines.extend(
            [
                "",
                f"{bold}{white}VALIDATED FILES{reset}  "
                f"{dim}limit {details['limit']}{reset}",
                divider,
            ]
        )
        for item in details["files"]:
            line_label = "line" if item["non_empty_line_count"] == 1 else "lines"
            lines.append(
                f"  {cyan}{item['relative_path']}{reset}\n"
                f"      {item['size_bytes']} bytes  {dim}|{reset}  "
                f"{item['non_empty_line_count']} {line_label}  {dim}|{reset}  "
                f"sha256 {dim}{item['sha256']}{reset}"
            )
        if details["files_truncated"]:
            lines.append(f"  {dim}... additional files omitted{reset}")
    if details["modules"]:
        lines.extend(
            [
                "",
                f"{bold}{white}PARSED MODULES{reset}  "
                f"{dim}limit {details['limit']}{reset}",
                divider,
            ]
        )
        for item in details["modules"]:
            lines.append(
                f"  {cyan}{item['module_id']}{reset}\n"
                f"      imports {item['imports']}  {dim}|{reset}  "
                f"definitions {item['definitions']}  {dim}|{reset}  "
                f"calls {item['calls']}  {dim}|{reset}  "
                f"bindings {item['bindings']}  {dim}|{reset}  "
                f"scopes {item['anonymous_scopes']}"
            )
        if details["modules_truncated"]:
            lines.append(f"  {dim}... additional modules omitted{reset}")
    if details["edges"]:
        lines.extend(
            [
                "",
                f"{bold}{white}CALL EDGES{reset}  {dim}limit {details['limit']}{reset}",
                divider,
            ]
        )
        for item in details["edges"]:
            target = item["target"] or "<dynamic>"
            if item["callee"] is None:
                destination = f"{yellow}UNRESOLVED{reset}  {dim}{item['reason']}{reset}"
            else:
                destination = (
                    f"{green}RESOLVED{reset}  "
                    f"{item['callee']['module_id']}:"
                    f"{item['callee']['qualified_name']}"
                )
            lines.append(
                f"  {dim}{item['caller_module_id']}:{item['line']}{reset}  "
                f"{cyan}{target}{reset}\n      -> {destination}"
            )
        if details["edges_truncated"]:
            lines.append(f"  {dim}... additional edges omitted{reset}")

    if report["warnings"]:
        lines.extend(["", f"{bold}{yellow}WARNINGS{reset}", divider])
        lines.extend(f"  {yellow}!{reset} {message}" for message in report["warnings"])

    findings = cast("list[dict[str, Any]]", report.get("findings") or [])
    reason = textwrap.wrap(str(coverage["reason"]), width=58)
    lines.extend(
        [
            "",
            f"{bold}{white}RESULT{reset}",
            divider,
            f"  {dim}STRUCTURE{reset}   {pass_label}",
            (
                f"  {dim}VERDICT{reset}     "
                + security_verdict_label(
                    coverage["security_verdict"], bold, green, yellow, red, reset
                )
            ),
        ]
    )
    if coverage["completed_through"] == "verification":
        lines.append(f"  {dim}FINDINGS{reset}    {len(findings)}")
    lines.extend(
        f"  {dim}{'MEANING' if index == 0 else '':<11}{reset} {text}"
        for index, text in enumerate(reason)
    )

    # A verdict without the findings behind it cannot be acted on.
    if findings:
        lines.extend(
            [
                "",
                f"{bold}{white}FINDINGS{reset}  {len(findings)} found",
                divider,
            ]
        )
        lines.extend(
            render_findings_table(
                findings, use_color, project_root=str(report["project"]["root"])
            )
        )
        if report.get("findings_truncated"):
            lines.append(f"  {dim}... additional findings omitted{reset}")

    environment = report.get("execution_environment")
    provenance = report["parser_provenance"]
    show_environment = report.get("command") != "scan"
    if show_environment and (environment is not None or provenance is not None):
        lines.extend(["", f"{bold}{white}ENVIRONMENT{reset}", divider])
    if show_environment and environment is not None:
        isolation = environment["isolation"]
        boundary = (
            "Docker container" if isolation == "docker_container" else "worker process"
        )
        backend = environment["resource_limit_backend"].replace("_", " ")
        memory_bytes = int(environment["memory_limit_bytes"])
        memory = (
            f"{memory_bytes // (1 << 30)} GiB"
            if memory_bytes % (1 << 30) == 0
            else f"{memory_bytes // (1 << 20)} MiB"
        )
        lines.extend(
            [
                f"  {dim}EXECUTION{reset}   {boundary}, {backend}",
                (
                    f"  {dim}LIMITS{reset}      "
                    f"{environment['wall_timeout_seconds']:.0f} s wall  "
                    f"{dim}|{reset}  {memory} memory  {dim}|{reset}  "
                    f"{environment['cpu_limit_seconds']} s CPU"
                ),
            ]
        )
        if isolation == "docker_container":
            lines.append(
                f"  {dim}ISOLATION{reset}   project read-only  {dim}|{reset}  "
                f"network none  {dim}|{reset}  image {environment['image_id']}"
            )
    if show_environment and provenance is not None:
        lines.append(
            f"  {dim}PARSER{reset}      {provenance['parser_name']} "
            f"{provenance['parser_version']}  {dim}|{reset}  "
            f"{provenance['grammar_name']} {provenance['grammar_version']}  "
            f"{dim}|{reset}  ABI {provenance['grammar_abi_version']}  "
            f"{dim}|{reset}  IR {provenance['ir_schema_version']}"
        )
    return "\n".join(lines)
