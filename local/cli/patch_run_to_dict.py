"""Serialize one local patch preview into a deterministic bounded report."""

from core_engine.patchers.contracts import PatchOutcomeState
from local.patching.local_patch_run import LocalPatchRun


def patch_run_to_dict(run: LocalPatchRun) -> dict[str, object]:
    """Return reviewer-visible proposal and reverification facts without source code."""

    result = run.baseline.verification_result
    local_findings = (
        result.verification_result.findings
        if result is not None and result.verification_result is not None
        else ()
    )
    interprocedural_findings = result.findings if result is not None else ()
    proposals: list[dict[str, object]] = []
    verified_proposals = 0
    for index, evaluation in enumerate(run.evaluations, start=1):
        outcome = evaluation.outcome
        last_attempt = outcome.attempts[-1]
        security_verified = outcome.state is PatchOutcomeState.VERIFIED_PENDING_APPROVAL
        coverage_partial = (
            outcome.state is PatchOutcomeState.COVERAGE_PARTIAL_PENDING_APPROVAL
        )
        if security_verified:
            verified_proposals += 1
        proposals.append(
            {
                "index": index,
                "proposal_id": outcome.proposal.proposal_id,
                "finding_id": outcome.finding_id,
                "cwe_id": outcome.proposal.cwe_id,
                "rule_id": outcome.proposal.rule_id,
                "rule_version": outcome.proposal.rule_version,
                "strategy_id": outcome.proposal.codemod_strategy_id,
                "strategy_version": outcome.proposal.codemod_strategy_version,
                "relative_path": evaluation.relative_path,
                "start_line": outcome.proposal.target_span.start_line + 1,
                "replacement_source": outcome.proposal.replacement_source,
                "required_import": outcome.proposal.required_import,
                "rationale": outcome.proposal.rationale,
                "outcome_id": outcome.outcome_id,
                "state": outcome.state.value,
                "security_verified": security_verified,
                "coverage_partial": coverage_partial,
                "functional_qualification": "not_run",
                "attempts": [
                    {
                        "number": attempt.attempt_number,
                        "outcome": attempt.outcome.value,
                        "project_completeness": attempt.reverification_result.completeness.value,
                        "limitations": len(attempt.reverification_result.limitations),
                    }
                    for attempt in outcome.attempts
                ],
                "before_sha256": outcome.proposal.source_sha256,
                "after_sha256": last_attempt.patched_snapshot.sha256,
            }
        )
    return {
        "schema_version": "aegis.patch-report/2.0.0",
        "project": {
            "root": run.baseline.project_root,
            "language": run.baseline.language_id.value,
        },
        "findings": {
            "total": len(local_findings) + len(interprocedural_findings),
            "local": len(local_findings),
            "interprocedural": len(interprocedural_findings),
            "unsupported_finding_ids": list(run.unsupported_finding_ids),
            "deferred_finding_ids": list(run.deferred_finding_ids),
        },
        "proposals": proposals,
        "security_verified_proposals": verified_proposals,
        "apply_requirements": {
            "functional_tests": "required",
            "functional_success_required": True,
            "final_rescan_and_retest": True,
            "rollback_on_final_failure": True,
        },
        "write_performed": False,
    }
