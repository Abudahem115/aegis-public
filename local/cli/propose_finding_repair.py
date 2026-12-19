"""Steps 15 and 16 for one finding: its proposals and their re-verification."""

from core_engine.patchers.contracts import PatchOutcomeState
from local.patching.local_patch_run import LocalPatchRun

from .finding_proposal import FindingProposal
from .finding_repair_outcome import FindingRepairOutcome
from .sanitize_terminal_value import sanitize_terminal_value
from .walk_finding import WalkFinding
from .walk_terminal_style import WalkTerminalStyle


def propose_finding_repair(
    run: LocalPatchRun,
    finding: WalkFinding,
    style: WalkTerminalStyle,
    finding_limit: int,
) -> FindingProposal:
    """Select this finding's first security-verified proposal, else a partial one.

    Only proposals made for this finding are considered, so one finding's
    repair is never approved as another's.
    """

    reset, dim = style.reset, style.dim
    cwe_id = sanitize_terminal_value(str(finding.row["cwe_id"]))
    skip = style.label("[SKIP]", style.yellow)
    lines: list[str] = []
    if not finding.evaluated:
        lines.append(
            style.stage(
                15,
                "PROPOSALS",
                skip,
                f"beyond the first {finding_limit} findings; not evaluated",
            )
        )
        return FindingProposal(lines, None, False, FindingRepairOutcome.NOT_REPAIRED)
    evaluations = [
        evaluation
        for evaluation in run.evaluations
        if evaluation.outcome.proposal.finding_id == finding.finding_id
    ]
    if not evaluations:
        lines.extend(
            [
                style.stage(
                    15,
                    "PROPOSALS",
                    skip,
                    f"no repair strategy exists for {cwe_id}",
                ),
                f"      {dim}Repairing this is a change a person has to choose.{reset}",
            ]
        )
        return FindingProposal(
            lines, None, False, FindingRepairOutcome.NOT_REPAIRABLE
        )

    verified: list[int] = []
    partial: list[int] = []
    lines.append(
        style.stage(
            15, "PROPOSALS", style.label("[PASS]", style.green), f"{len(evaluations)} proposed"
        )
    )
    for index, evaluation in enumerate(evaluations, start=1):
        outcome = evaluation.outcome
        proposal = outcome.proposal
        replaced_source = proposal.source_snapshot.content[
            proposal.target_span.start_byte : proposal.target_span.end_byte
        ].decode("utf-8", errors="replace")
        if outcome.state is PatchOutcomeState.VERIFIED_PENDING_APPROVAL:
            verified.append(index)
            mark = f"{style.green}[SECURITY VERIFIED]{reset}"
        elif outcome.state is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL:
            partial.append(index)
            mark = f"{style.yellow}[FINDING REMOVED, COVERAGE PARTIAL]{reset}"
        else:
            mark = f"{style.yellow}[MANUAL]{reset}"
        lines.extend(
            [
                (
                    f"      {index:02}  {mark}  "
                    f"{style.cyan}{sanitize_terminal_value(evaluation.relative_path)}:"
                    f"{proposal.target_span.start_line + 1}{reset}"
                ),
                f"          BEFORE  {sanitize_terminal_value(replaced_source)}",
                f"          AFTER   {sanitize_terminal_value(proposal.replacement_source)}",
                f"          {dim}STRATEGY  {proposal.codemod_strategy_id}{reset}",
            ]
        )
        if proposal.required_import is not None:
            # The import is part of what the person approves, so it is shown
            # beside the replacement rather than applied out of sight.
            lines.append(
                "          IMPORT  "
                f"{sanitize_terminal_value(proposal.required_import)}  "
                f"{dim}(added when absent){reset}"
            )
    if not verified and not partial:
        states = sorted({item.outcome.state.value for item in evaluations})
        lines.extend(
            [
                style.stage(
                    16,
                    "RE-VERIFICATION",
                    style.label("[STOP]", style.yellow),
                    "no patched copy re-scanned complete and free of findings",
                ),
                f"      {dim}states: {', '.join(states)}{reset}",
                (
                    f"      {dim}A repair counts only when a full re-scan of the "
                    f"patched copy proves it.{reset}"
                ),
            ]
        )
        return FindingProposal(lines, None, False, FindingRepairOutcome.NOT_REPAIRED)

    coverage_partial = not verified
    selected = verified[0] if verified else partial[0]
    if coverage_partial:
        lines.extend(
            [
                style.stage(
                    16,
                    "RE-VERIFICATION",
                    style.label("[PARTIAL]", style.yellow),
                    f"{len(partial)} of {len(evaluations)} removed the finding; "
                    "family coverage stayed partial, so not proven complete",
                ),
                (
                    f"      {dim}selected {selected:02}; approving it needs the "
                    f"partial-coverage phrase{reset}"
                ),
            ]
        )
    else:
        lines.extend(
            [
                style.stage(
                    16,
                    "RE-VERIFICATION",
                    style.label("[PASS]", style.green),
                    f"{len(verified)} of {len(evaluations)} verified by a full "
                    "re-scan of a patched copy",
                ),
                (
                    f"      {dim}selected {selected:02}, the first verified "
                    f"proposal{reset}"
                ),
            ]
        )
    return FindingProposal(
        lines, evaluations[selected - 1], coverage_partial, None
    )
