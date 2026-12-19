"""Walk one project from discovery to approved, verified writes, one finding at a time.

`aegis scan PROJECT --fix` is one entry point for the whole tool: the analysis
layers, then the repair, then a person's approval. It adds no gate and relaxes
none. Every step after the analysis is the one `aegis patch --apply` already
runs -- a proposal, a full re-scan of a patched temporary copy, baseline and
patched unit tests in Docker, the exact typed phrase, and an atomic write
followed by a final re-scan, re-test and rollback.

The findings are listed as a table, then taken in that order. Each gets its
own proposal, tests and decision: the person approves it, skips it with an
empty answer, or it cannot be repaired, and the walk moves to the next. After
every write the project is analyzed again, so the next proposal is made
against the file as it now is, never against the bytes before the last
repair. The walk ends early only for a cause that would stop every later
finding too -- Docker, the project's own tests, or a refused write.

Two choices are made for the operator, and both are printed. A finding's first
security-verified proposal is taken, in the order `aegis patch` lists them. And
analysis runs in-process with the built-in exclusions only, the boundary
`aegis patch` uses, so an option that would change that boundary is refused
rather than ignored.
"""

import argparse
import functools
import sys
from collections import Counter
from collections.abc import Callable

from core_engine.exceptions import PatchApplicationDeniedError
from local.config import resolve_scan_configuration
from local.docker.docker_daemon_start_result import DockerDaemonStartResult
from local.docker.docker_daemon_state import DockerDaemonState
from local.docker.ensure_docker_daemon_running import ensure_docker_daemon_running
from local.patching import run_patch_preview
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.run_docker_functional_test import run_docker_functional_test

from .derive_security_verdict import derive_security_verdict
from .exit_code import ExitCode
from .exit_code_for_security_verdict import exit_code_for_security_verdict
from .finding_repair_outcome import FindingRepairOutcome
from .fix_walk_refused_options import fix_walk_refused_options
from .print_docker_wait import print_docker_wait
from .propose_finding_repair import propose_finding_repair
from .qualify_approve_and_write import qualify_approve_and_write
from .render_findings_table import render_findings_table
from .render_layer_trace import render_layer_trace
from .render_repair_overview import render_repair_overview
from .rule_policy import RulePolicy
from .sanitize_terminal_value import sanitize_terminal_value
from .terminal_supports_color import terminal_supports_color
from .walk_finding import WalkFinding
from .walk_findings import walk_findings
from .walk_terminal_style import WalkTerminalStyle

# The number of findings `aegis patch` evaluates by default.
FIX_FINDING_LIMIT = 20


def run_scan_fix(
    arguments: argparse.Namespace,
    functional_test_runner: Callable[
        ..., FunctionalTestResult
    ] = run_docker_functional_test,
    prompt: Callable[[str], str] = input,
    docker_starter: Callable[[Callable[[str], None]], DockerDaemonStartResult]
    | None = None,
    findings_already_shown: bool = False,
) -> int:
    """Walk analysis into repair and approval, one finding after another."""

    refused = fix_walk_refused_options(arguments)
    if refused:
        raise PatchApplicationDeniedError(
            "--fix cannot be combined with " + ", ".join(refused) + ".",
            "The walk analyzes in-process with the built-in exclusions only, as "
            "aegis patch does; an option that changes that boundary is refused "
            "rather than ignored.",
        )

    rule_policy = RulePolicy(arguments.rule_policy)
    configuration = resolve_scan_configuration(
        arguments.project,
        arguments.language,
        project_configuration_enabled=not arguments.no_config,
    )
    use_color = terminal_supports_color(arguments.color, sys.stdout)
    style = WalkTerminalStyle.for_terminal(use_color)
    reset, bold, dim = style.reset, style.bold, style.dim
    stop = style.label("[STOP]", style.yellow)

    run = run_patch_preview(
        arguments.project,
        configuration.language_id,
        FIX_FINDING_LIMIT,
        rule_policy,
    )
    trace = (
        render_repair_overview(run.baseline, rule_policy, use_color)
        if findings_already_shown
        else render_layer_trace(run.baseline, rule_policy, use_color)
    )
    print(trace)
    findings = walk_findings(run)
    if not findings:
        lines = style.heading("REPAIR AND APPROVAL")
        lines.append(
            f"  {dim}There is no finding to repair, so the walk ends after the "
            f"analysis layers.{reset}"
        )
        print("\n".join(lines), flush=True)
        verdict = derive_security_verdict(run.baseline.verification_result)
        return int(exit_code_for_security_verdict(verdict))

    if docker_starter is None and functional_test_runner is run_docker_functional_test:
        # Only the real runner needs the daemon; an injected runner does not.
        docker_starter = ensure_docker_daemon_running
    docker_ready = docker_starter is None
    outcomes: Counter[FindingRepairOutcome] = Counter()
    # Findings left in the project (skipped, or not repairable) are passed over
    # when the project is analyzed again. They come first among findings of the
    # same family, file and rule, because the walk takes findings in order.
    left_in_place: Counter[tuple[str, str, str]] = Counter()
    visited = 0
    stopped = False
    while visited < 100:
        seen: Counter[tuple[str, str, str]] = Counter()
        pending: list[WalkFinding] = []
        for finding in findings:
            seen[finding.key] += 1
            if seen[finding.key] > left_in_place[finding.key]:
                pending.append(finding)
        if not pending:
            break
        finding = pending[0]
        visited += 1
        total = visited + len(pending) - 1
        header = style.heading(f"REPAIR {visited} OF {total}")
        header.extend(
            render_findings_table(
                [finding.row],
                use_color,
                [finding.repair_available],
                run.baseline.project_root,
            )
        )
        proposal = propose_finding_repair(run, finding, style, FIX_FINDING_LIMIT)
        print("\n".join(header + proposal.lines), flush=True)
        if proposal.evaluation is None:
            outcome = proposal.outcome or FindingRepairOutcome.NOT_REPAIRED
        else:
            if not sys.stdin.isatty() or not sys.stdout.isatty():
                raise PatchApplicationDeniedError(
                    "Patch application requires an interactive text terminal.",
                    "A redirected aegis scan --fix stops after security "
                    "re-verification: no Docker test ran and no file was modified.",
                )
            if not docker_ready and docker_starter is not None:
                docker = docker_starter(functools.partial(print_docker_wait, style))
                if docker.state is DockerDaemonState.NOT_RUNNING:
                    lines = [
                        style.stage(
                            17, "FUNCTIONAL TESTS", stop, "Docker is not running"
                        ),
                        f"      {dim}{sanitize_terminal_value(docker.detail)}{reset}",
                    ]
                    lines.extend(
                        style.stopped(
                            "Docker is not running, so the project's tests could not "
                            "run. Start Docker Desktop, wait until it reports that "
                            "the engine is running, and run the same command again."
                        )
                    )
                    print("\n".join(lines), flush=True)
                    outcomes[FindingRepairOutcome.STOPPED] += 1
                    stopped = True
                    break
                if docker.state is DockerDaemonState.STARTED:
                    print(
                        style.stage(
                            17,
                            "FUNCTIONAL TESTS",
                            style.label("[PASS]", style.green),
                            "Docker Desktop started",
                        ),
                        flush=True,
                    )
                docker_ready = True
            outcome = qualify_approve_and_write(
                run,
                proposal.evaluation,
                proposal.coverage_partial,
                arguments.test_image,
                rule_policy,
                style,
                functional_test_runner,
                prompt,
            )
        outcomes[outcome] += 1
        if outcome is FindingRepairOutcome.STOPPED:
            stopped = True
            break
        if outcome is FindingRepairOutcome.REPAIRED:
            # The file changed: propose the next repair against what it is now.
            run = run_patch_preview(
                arguments.project,
                configuration.language_id,
                FIX_FINDING_LIMIT,
                rule_policy,
            )
            findings = walk_findings(run)
        else:
            left_in_place[finding.key] += 1

    repaired = outcomes[FindingRepairOutcome.REPAIRED]
    # After a write `findings` was re-derived, so this is what is left now.
    remaining = len(findings)
    lines = style.heading("SUMMARY")
    lines.append(
        f"  repaired {bold}{style.green}{repaired}{reset}   "
        f"skipped {outcomes[FindingRepairOutcome.SKIPPED]}   "
        f"not repaired {outcomes[FindingRepairOutcome.NOT_REPAIRED]}   "
        f"no repair strategy {outcomes[FindingRepairOutcome.NOT_REPAIRABLE]}"
    )
    if stopped:
        lines.append(
            f"  {bold}{style.yellow}STOPPED{reset}  the findings after this one "
            "were not reached"
        )
    if not repaired:
        lines.append("  No project file was modified.")
    elif remaining:
        lines.append(
            f"  {remaining} finding{'s' if remaining != 1 else ''} still in the "
            "project; run aegis scan again to see them"
        )
    print("\n".join(lines), flush=True)
    return int(ExitCode.FINDINGS_PRESENT if remaining else ExitCode.SUCCESS)
