"""Validate the raw worker projection, not source proof or signed provenance."""

from core_engine.parsers.languages.python.constants import (
    GRAMMAR_NAME,
    IR_SCHEMA_VERSION,
    PARSER_NAME,
    PYTHON_GRAMMAR_ABI_VERSION,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    TREE_SITTER_PACKAGE_VERSION,
)
from core_engine.parsers.limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from local.cli.constants import MAX_REPORTED_FINDINGS
from local.sandbox.sandbox_execution_error import SandboxExecutionError

from .constants import PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA
from .preview_coverage import preview_coverage
from .preview_integer import preview_integer
from .preview_json_value import preview_json_value
from .preview_list import preview_list
from .preview_object import preview_object
from .preview_projection import preview_projection
from .preview_text import preview_text


def validate_project_code_preview_report(value: object) -> None:
    preview_json_value(value)
    report = preview_object(
        value,
        {
            "schema_version",
            "command",
            "status",
            "project",
            "coverage",
            "stages",
            "parser_provenance",
            "warnings",
            "details",
            "findings",
            "findings_truncated",
            "selected_policy_coverage",
            "experimental_project_code",
        },
    )
    if (
        report["schema_version"] != PROJECT_CODE_PREVIEW_WORKER_REPORT_SCHEMA
        or report["command"] != "scan"
        or report["status"] != "front_end_passed"
    ):
        raise SandboxExecutionError(
            "Expected the complete opt-in preview worker report."
        )
    project = preview_object(report["project"], {"root", "language"})
    preview_text(project["root"])
    findings = preview_list(report["findings"], MAX_REPORTED_FINDINGS)
    if type(report["findings_truncated"]) is not bool:
        raise SandboxExecutionError("Project-code preview finding bound is invalid.")
    if project["language"] != "python":
        raise SandboxExecutionError(
            "Project-code preview has no adapter for this language."
        )
    stages = preview_list(report["stages"], 4)
    names = ("discovery", "validation", "parsers", "linking")
    if len(stages) != len(names):
        raise SandboxExecutionError("Project-code preview omitted a frontend stage.")
    stage_metrics: list[dict[str, object]] = []
    metric_keys = (
        {"source_files"},
        {"snapshots", "source_bytes", "non_empty_lines", "warnings"},
        {
            "modules",
            "imports",
            "definitions",
            "calls",
            "bindings",
            "anonymous_scopes",
            "parse_cache",
        },
        {"edges", "resolved", "unresolved"},
    )
    for raw, name, keys in zip(stages, names, metric_keys, strict=True):
        stage = preview_object(raw, {"name", "status", "metrics"})
        if stage["name"] != name or stage["status"] != "passed":
            raise SandboxExecutionError(
                "Project-code preview has an invalid stage order or status."
            )
        metrics = preview_object(stage["metrics"], keys)
        for key, count in metrics.items():
            if key != "parse_cache":
                preview_integer(count, MAX_PROJECT_SOURCE_BYTES)
        stage_metrics.append(metrics)
    modules = preview_integer(stage_metrics[2]["modules"], MAX_PROJECT_SOURCES, 1)
    if (
        stage_metrics[0]["source_files"] != modules
        or stage_metrics[1]["snapshots"] != modules
    ):
        raise SandboxExecutionError(
            "Project-code preview lost captured source/module parity."
        )
    cache = preview_object(stage_metrics[2]["parse_cache"], {"hits", "misses"})
    if (
        sum(preview_integer(count, MAX_PROJECT_SOURCES) for count in cache.values())
        != modules
    ):
        raise SandboxExecutionError(
            "Project-code preview cache inventory is inconsistent."
        )
    links = stage_metrics[3]
    if (
        preview_integer(links["resolved"], MAX_PROJECT_SOURCE_BYTES)
        + preview_integer(links["unresolved"], MAX_PROJECT_SOURCE_BYTES)
        != links["edges"]
    ):
        raise SandboxExecutionError(
            "Project-code preview link inventory is inconsistent."
        )
    provenance = preview_object(
        report["parser_provenance"],
        {
            "ir_schema_version",
            "parser_name",
            "parser_version",
            "grammar_name",
            "grammar_version",
            "grammar_abi_version",
        },
    )
    for key, item in provenance.items():
        if key == "grammar_abi_version":
            preview_integer(item, 1000, 1)
        else:
            preview_text(item, 256)
    if provenance != {
        "ir_schema_version": IR_SCHEMA_VERSION,
        "parser_name": PARSER_NAME,
        "parser_version": TREE_SITTER_PACKAGE_VERSION,
        "grammar_name": GRAMMAR_NAME,
        "grammar_version": PYTHON_GRAMMAR_PACKAGE_VERSION,
        "grammar_abi_version": PYTHON_GRAMMAR_ABI_VERSION,
    }:
        raise SandboxExecutionError(
            "Project-code preview grammar and parser provenance drifted."
        )
    warnings = preview_list(report["warnings"], MAX_PROJECT_SOURCES)
    if (
        any(type(warning) is not str for warning in warnings)
        or len(warnings) != stage_metrics[1]["warnings"]
    ):
        raise SandboxExecutionError("Project-code preview warnings are inconsistent.")
    details = preview_object(
        report["details"],
        {
            "limit",
            "files",
            "files_truncated",
            "modules",
            "modules_truncated",
            "edges",
            "edges_truncated",
        },
    )
    if (
        preview_integer(details["limit"], 0) != 0
        or details["files"] != []
        or details["modules"] != []
        or details["edges"] != []
        or details["files_truncated"] is not True
        or details["modules_truncated"] is not True
        or details["edges_truncated"] is not (links["edges"] != 0)
    ):
        raise SandboxExecutionError(
            "Preview uses its dedicated projection, not inspect details."
        )
    projection = preview_projection(report["experimental_project_code"])
    selected = preview_object(
        report["selected_policy_coverage"],
        {
            "completed_through",
            "security_verdict",
            "reason",
            "finding_count",
            "completeness",
            "execution_status",
            "limitation_count",
            "family_coverage",
            "rule_policy",
            "verification_config_id",
        },
    )
    selected_count = preview_integer(
        selected["finding_count"], MAX_PROJECT_SOURCE_BYTES
    )
    if (
        (not report["findings_truncated"] and len(findings) != selected_count)
        or (report["findings_truncated"] and len(findings) > selected_count)
    ):
        raise SandboxExecutionError(
            "Project-code preview selected-policy finding inventory is inconsistent."
        )
    preview_coverage(report, projection["finding_count"], modules)
