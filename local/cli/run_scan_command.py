"""Execute the user-facing local structural scan command."""

import argparse
import json
import sys
from collections.abc import Callable
from functools import partial

from local.config import (
    attach_scan_configuration_to_report,
    resolve_scan_configuration,
)
from local.git import attach_scan_scope_to_report, capture_git_changes
from local.project_code_preview.constants import PROJECT_CODE_PREVIEW_REPORT_SCHEMA
from local.project_code_preview.validate_project_code_preview_controller_report import (
    validate_project_code_preview_controller_report,
)
from local.project_code_preview.validate_project_code_preview_policy import (
    validate_project_code_preview_policy,
)
from local.sandbox.isolation_mode import IsolationMode
from local.sandbox.run_docker_frontend import run_docker_frontend
from local.sandbox.run_isolated_frontend import run_isolated_frontend
from local.sandbox.run_isolated_with_elapsed_timer import (
    run_isolated_with_elapsed_timer,
)

from .exit_code_for_security_verdict import exit_code_for_security_verdict
from .fix_walk_refused_options import fix_walk_refused_options
from .pipeline_stage import PipelineStage
from .render_text_report import render_text_report
from .rule_policy import RulePolicy
from .run_scan_fix import run_scan_fix
from .security_verdict_from_dict import security_verdict_from_dict
from .terminal_supports_color import terminal_supports_color
from .validate_benchmark_evidence_policy import validate_benchmark_evidence_policy
from .validate_container_signature_policy import validate_container_signature_policy


def run_scan_command(
    arguments: argparse.Namespace,
    prompt: Callable[[str], str] = input,
) -> int:
    """Run every implemented front-end stage and emit a bounded summary.

    In an interactive terminal, a scan that finds something asks whether to
    walk straight on into repair, so one command can scan, verify and repair.
    Answering anything but yes ends the scan exactly as before. The walk is the
    `--fix` walk unchanged: nothing is written until the person types the
    approval phrase it shows. A redirected or JSON scan is never asked.
    """

    if arguments.fix:
        return run_scan_fix(arguments)
    isolation = IsolationMode(arguments.isolation)
    rule_policy = RulePolicy(arguments.rule_policy)
    preview = getattr(arguments, "experimental_project_code", False)
    validate_project_code_preview_policy(
        preview,
        arguments.output_format,
        isolation.value,
        arguments.benchmark_evidence,
        arguments.changed_only,
        PipelineStage.VERIFICATION,
        "scan",
        rule_policy,
    )
    validate_container_signature_policy(
        isolation,
        arguments.signing_key,
        arguments.signature,
        arguments.allow_unsigned_engine_image,
    )
    validate_benchmark_evidence_policy(
        arguments.benchmark_evidence,
        arguments.output_format,
        PipelineStage.VERIFICATION,
    )
    resolved_configuration = resolve_scan_configuration(
        arguments.project,
        arguments.language,
        project_configuration_enabled=not arguments.no_config,
    )
    project_configuration = resolved_configuration.project_configuration
    excluded_dirs = tuple(arguments.exclude or ())
    git_change_set = None
    changed_relative_paths: tuple[str, ...] | None = None
    if arguments.changed_only:
        # Fails closed with GitCaptureError (never silently falls back to a
        # full scan) when the project is not a usable Git working tree.
        git_change_set = capture_git_changes(arguments.project)
        changed_relative_paths = git_change_set.changed_relative_paths
    if isolation is IsolationMode.CONTAINER:
        execution_runner = partial(
            run_docker_frontend,
            image_reference=arguments.engine_image,
            excluded_dirs=excluded_dirs,
            changed_relative_paths=changed_relative_paths,
            signing_key_path=arguments.signing_key,
            signature_path=arguments.signature,
            wall_timeout_seconds=project_configuration.wall_timeout_seconds,
            memory_limit_bytes=project_configuration.memory_limit_bytes,
            cpu_limit_seconds=project_configuration.cpu_limit_seconds,
            benchmark_evidence=arguments.benchmark_evidence,
            rule_policy=rule_policy,
        )
    else:
        execution_runner = partial(
            run_isolated_frontend,
            excluded_dirs=excluded_dirs,
            changed_relative_paths=changed_relative_paths,
            wall_timeout_seconds=project_configuration.wall_timeout_seconds,
            memory_limit_bytes=project_configuration.memory_limit_bytes,
            cpu_limit_seconds=project_configuration.cpu_limit_seconds,
            benchmark_evidence=arguments.benchmark_evidence,
            rule_policy=rule_policy,
            experimental_project_code=preview,
        )
    interactive_text = (
        arguments.output_format == "text"
        and sys.stdout.isatty()
        and sys.stderr.isatty()
    )
    if interactive_text:
        execution = run_isolated_with_elapsed_timer(
            arguments.project,
            resolved_configuration.language_id,
            PipelineStage.VERIFICATION,
            "scan",
            0,
            sys.stderr,
            terminal_supports_color(arguments.color, sys.stderr),
            execution_runner,
        )
        report = execution.report
        phase_timings = execution.phase_timings
        total_duration_seconds = execution.total_duration_seconds
    else:
        execution = execution_runner(
            arguments.project,
            resolved_configuration.language_id,
            PipelineStage.VERIFICATION,
            "scan",
            0,
        )
        report = execution.report
        phase_timings = ()
        total_duration_seconds = None
    report = attach_scan_configuration_to_report(report, resolved_configuration)
    report = attach_scan_scope_to_report(report, git_change_set)
    if preview:
        report["schema_version"] = PROJECT_CODE_PREVIEW_REPORT_SCHEMA
        validate_project_code_preview_controller_report(report)
    if arguments.output_format == "json":
        print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(
            render_text_report(
                report,
                terminal_supports_color(arguments.color, sys.stdout),
                phase_timings,
                total_duration_seconds,
            )
        )
    verdict = security_verdict_from_dict(report["coverage"])
    if (
        verdict.finding_count > 0
        and arguments.output_format == "text"
        and sys.stdin.isatty()
        and sys.stdout.isatty()
        and not fix_walk_refused_options(arguments)
    ):
        try:
            answer = prompt(
                "\nRepair these findings one at a time? Each repair is re-scanned "
                "and tested in Docker,\nand a file changes only after you type "
                "its approval phrase. [y/N] "
            )
        except (EOFError, KeyboardInterrupt):
            answer = ""
        if answer.strip().lower() in ("y", "yes"):
            return run_scan_fix(arguments, findings_already_shown=True)
    return int(exit_code_for_security_verdict(verdict))
