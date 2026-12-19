"""Render one project's pass through the five analysis layers.

`aegis scan --fix` walks a project from discovery to an approved write. This
renders the analysis half from the same in-process result the repair half is
built on, so the findings shown are exactly the ones the proposals answer.

The stages of the pipeline are grouped into five layers, in the order the
architecture draws them. Each line restates only what the result retains.
Control-flow graphs, reaching definitions and taint flows are rebuilt inside
each rule and are not kept as results of their own, so they are shown where
the result does keep them: on each finding, as the definition chain the value
followed and the witness path through the graph. A count the result does not
hold would be an invented one.
"""

from collections import Counter
from typing import Any

from core_engine.parsers import CallResolutionStatus
from core_engine.verifiers.contracts import (
    ConstraintEvaluation,
    ConstraintKind,
    VerificationExecutionStatus,
)
from core_engine.verifiers.project_verification import (
    ProjectVerificationCompleteness,
)

from .cli_finding_order_key import cli_finding_order_key
from .cli_finding_row import cli_finding_row
from .count_noun import count_noun
from .derive_security_verdict import derive_security_verdict
from .frontend_result import FrontendResult
from .rule_policy import RulePolicy
from .sanitize_terminal_value import sanitize_terminal_value
from .security_verdict_label import security_verdict_label
from .summarize_solver_results import summarize_solver_results
from .walk_terminal_style import WalkTerminalStyle

MAX_LISTED_REASONS = 5


def render_layer_trace(
    result: FrontendResult,
    rule_policy: RulePolicy,
    use_color: bool = False,
) -> str:
    """Show each layer's outcome and the verdict for one analyzed project."""

    style = WalkTerminalStyle.for_terminal(use_color)
    reset, bold, dim = style.reset, style.bold, style.dim
    cyan, green, yellow, red = style.cyan, style.green, style.yellow, style.red
    passed = style.label("[PASS]", green)
    ran = style.label("[RUN]", cyan)
    partial = style.label("[PARTIAL]", yellow)

    policy = (
        f"{cyan}reviewed{reset}"
        if rule_policy is RulePolicy.REVIEWED
        else (
            f"{yellow}{rule_policy.value}{reset}  {dim}experimental rules are "
            f"enabled; not the reviewed product policy{reset}"
        )
    )
    lines = [
        f"{bold}{style.white}SCAN AND FIX / LOCAL PROJECT{reset}",
        style.divider,
        f"  {dim}TARGET{reset}      {sanitize_terminal_value(result.project_root)}",
        f"  {dim}LANGUAGE{reset}    {cyan}{result.language_id.value}{reset}",
        f"  {dim}POLICY{reset}      {policy}",
        (
            f"  {dim}EXECUTION{reset}   in-process, built-in exclusions only  "
            f"{dim}(the boundary aegis patch uses){reset}"
        ),
    ]

    modules = result.modules
    edges = result.call_graph.edges if result.call_graph is not None else ()
    resolved = sum(edge.status is CallResolutionStatus.RESOLVED for edge in edges)
    lines.extend(style.heading("LAYER 1  STRUCTURAL FRONT END"))
    lines.extend(
        [
            style.stage(
                1,
                "DISCOVERY",
                passed,
                count_noun(len(result.relative_paths), "source file"),
            ),
            style.stage(
                2,
                "VALIDATION",
                passed,
                f"{count_noun(len(result.snapshots), 'immutable snapshot')}, "
                f"{sum(snapshot.size_bytes for snapshot in result.snapshots)} bytes",
            ),
            style.stage(
                3,
                "PARSE / IR",
                passed,
                f"{count_noun(len(modules), 'module')}, "
                f"{sum(len(m.parsed_module.imports) for m in modules)} imports, "
                f"{sum(len(m.parsed_module.definitions) for m in modules)} "
                "definitions, "
                f"{sum(len(m.parsed_module.calls) for m in modules)} calls",
            ),
            style.stage(
                4,
                "LINK",
                passed,
                f"{count_noun(len(edges), 'call edge')}, {resolved} resolved, "
                f"{len(edges) - resolved} unresolved",
            ),
        ]
    )
    lines.extend(
        f"      {yellow}!{reset} {sanitize_terminal_value(message)}"
        for message in result.warnings
    )

    verification = result.verification_result
    verdict = derive_security_verdict(verification)
    verdict_lines = [
        style.divider,
        "  VERDICT  "
        + security_verdict_label(
            verdict.status.value, bold, green, yellow, red, reset
        ),
        f"  {dim}{verdict.reason}{reset}",
    ]
    if verification is None:
        lines.extend(style.heading("LAYERS 2-5  NOT RUN"))
        lines.append(
            f"  {dim}No module was parsed, so nothing reached verification.{reset}"
        )
        lines.extend(verdict_lines)
        return "\n".join(lines)

    local = verification.verification_result
    local_evaluations = local.rule_evaluations if local is not None else ()
    local_findings = local.findings if local is not None else ()
    rule_ids = {evaluation.rule_id for evaluation in local_evaluations} | {
        rule_result.rule_id for rule_result in verification.rule_results
    }
    rule_statuses = Counter(
        [evaluation.execution_status.value for evaluation in local_evaluations]
        + [
            rule_result.execution_status.value
            for rule_result in verification.rule_results
        ]
    )
    # A local candidate's path-feasibility answer is composed into its
    # violation constraint, and only that evaluation is kept -- one per
    # candidate. A cross-function candidate keeps both. Counting path
    # evaluations alone reported no candidate beside a solved finding.
    constraints: list[ConstraintEvaluation] = [
        constraint
        for evaluation in local_evaluations
        for constraint in evaluation.constraint_evaluations
    ]
    crossing_candidates = verification.candidate_evaluations
    constraints.extend(
        candidate.violation_evaluation for candidate in crossing_candidates
    )
    violations = [
        constraint
        for constraint in constraints
        if constraint.constraint_kind is ConstraintKind.CANDIDATE_RULE_VIOLATION
    ]
    crossing_paths = [candidate.path_evaluation for candidate in crossing_candidates]

    # Same pairing rule as findings_to_dicts: report the path the operator
    # typed against, and fall back to the absolute one if the orders diverge.
    path_by_module_id = {
        module.module_id: module.parsed_module.path for module in modules
    }
    if len(result.relative_paths) == len(modules):
        path_by_module_id = {
            module.module_id: relative
            for module, relative in zip(modules, result.relative_paths, strict=True)
        }
    witnessed: list[tuple[dict[str, Any], int, int]] = []
    for local_finding in local_findings:
        evidence = local_finding.evidence
        path = path_by_module_id.get(evidence.module_id, evidence.module_id)
        witnessed.append(
            (
                cli_finding_row(local_finding, "intraprocedural", path, path),
                len(evidence.definition_ids),
                len(evidence.witness_cfg_node_ids),
            )
        )
    for crossing_finding in verification.findings:
        crossing = crossing_finding.evidence
        witnessed.append(
            (
                cli_finding_row(
                    crossing_finding,
                    "interprocedural",
                    path_by_module_id.get(
                        crossing.source_module_id, crossing.source_module_id
                    ),
                    path_by_module_id.get(
                        crossing.sink_module_id, crossing.sink_module_id
                    ),
                ),
                len(crossing.terminal_seed_definition_ids),
                len(crossing.witness_cfg_node_ids),
            )
        )
    # The position breaks ties, so two rows are never compared as dicts.
    ordered = sorted(
        (cli_finding_order_key(row), position, row, chain, witness)
        for position, (row, chain, witness) in enumerate(witnessed)
    )

    lines.extend(style.heading("LAYER 2  FLOW ANALYSIS"))
    lines.extend(
        [
            style.stage(
                5,
                "CFG / DATA FLOW",
                ran,
                "per function; each finding keeps its witness path",
            ),
            style.stage(
                6,
                "TAINT",
                ran,
                "source to sink; each finding keeps its definition chain",
            ),
        ]
    )

    rules_complete = set(rule_statuses) <= {VerificationExecutionStatus.COMPLETE.value}
    rule_summary = ", ".join(
        f"{count} {status}" for status, count in sorted(rule_statuses.items())
    )
    if not violations:
        path_summary = "no candidate, nothing to solve"
    else:
        path_summary = "Z3 per candidate; the answer feeds its violation constraint"
        if crossing_paths:
            path_summary += (
                f"; cross-function paths {summarize_solver_results(crossing_paths)}"
            )
    lines.extend(style.heading("LAYER 3  RULES AND PATH FEASIBILITY"))
    lines.extend(
        [
            style.stage(
                7,
                "RULES",
                passed if rules_complete else partial,
                f"{count_noun(len(rule_ids), 'rule')}, {rule_summary or 'none ran'}",
            ),
            style.stage(
                8, "CANDIDATES", ran, f"{len(violations)} carried to the solver"
            ),
            style.stage(9, "PATH CONSTRAINT", ran, path_summary),
        ]
    )

    outcomes = Counter(str(row["neutralization_outcome"]) for row, _, _ in witnessed)
    neutralization = (
        "on findings: "
        + ", ".join(f"{count} {outcome}" for outcome, count in sorted(outcomes.items()))
        if witnessed
        else "recorded on findings; there are none"
    )
    lines.extend(style.heading("LAYER 4  NEUTRALIZATION AND PROOF"))
    lines.extend(
        [
            style.stage(10, "NEUTRALIZATION", ran, neutralization),
            style.stage(11, "VIOLATION", ran, summarize_solver_results(violations)),
            style.stage(
                12,
                "WITNESS / FINDING",
                style.label("[FOUND]", red) if witnessed else passed,
                (
                    f"{count_noun(len(witnessed), 'finding')}, each with a "
                    "witness path"
                    if witnessed
                    else "no finding"
                ),
            ),
        ]
    )
    for _key, _position, row, chain_length, witness_length in ordered:
        shown = sanitize_terminal_value(row)
        source = shown["source"]
        sink = shown["sink"]
        flow = (
            f"{'.'.join(source['target_path'])} -> {'.'.join(sink['target_path'])}"
        )
        lines.extend(
            [
                (
                    f"      {bold}{red}{shown['cwe_id']}{reset}  "
                    f"{cyan}{sink['path']}:{sink['line']}:{sink['column']}{reset}  "
                    f"{flow}"
                ),
                (
                    f"          {dim}from {source['path']}:{source['line']}:"
                    f"{source['column']}  |  definition chain {chain_length}  |  "
                    f"witness {witness_length} CFG nodes{reset}"
                ),
                f"          {dim}{shown['rule_id']}@{shown['rule_version']}{reset}",
            ]
        )

    coverage = verification.family_coverage_results
    cwe_ids = {cwe_id for value in coverage for cwe_id in value.cwe_ids}
    gaps = [gap for value in coverage for gap in value.gaps]
    profile = (
        f"{coverage[0].profile_id}@{coverage[0].profile_version}"
        if coverage
        else "no profile"
    )
    complete = verification.completeness is ProjectVerificationCompleteness.COMPLETE
    lines.extend(style.heading("LAYER 5  FAMILY COVERAGE AND VERDICT"))
    lines.append(
        style.stage(
            13,
            "FAMILY COVERAGE",
            partial if gaps else passed,
            f"{len(cwe_ids)} {'family' if len(cwe_ids) == 1 else 'families'} "
            f"accounted, {count_noun(len(gaps), 'gap')}  {dim}{profile}{reset}",
        )
    )
    for gap in gaps[:MAX_LISTED_REASONS]:
        gap_path = path_by_module_id.get(gap.module_id, gap.module_id)
        lines.append(
            f"      {yellow}!{reset} {gap.cwe_id} {gap.reason_code}  "
            f"{sanitize_terminal_value(gap_path)}:{gap.sample_span.start_line + 1}"
        )
    if len(gaps) > MAX_LISTED_REASONS:
        lines.append(f"      {dim}... {len(gaps) - MAX_LISTED_REASONS} more{reset}")
    reasons = Counter(limitation.reason_code for limitation in verification.limitations)
    lines.append(
        style.stage(
            14,
            "COMPLETENESS",
            passed if complete else partial,
            f"{verification.completeness.value}, "
            f"{count_noun(len(verification.limitations), 'limitation')}",
        )
    )
    listed = sorted(reasons.items())
    for reason, count in listed[:MAX_LISTED_REASONS]:
        lines.append(f"      {yellow}!{reset} {reason}  x{count}")
    if len(listed) > MAX_LISTED_REASONS:
        lines.append(
            f"      {dim}... {len(listed) - MAX_LISTED_REASONS} more reasons{reset}"
        )
    lines.extend(verdict_lines)
    return "\n".join(lines)
