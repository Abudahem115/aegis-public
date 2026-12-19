"""Assess the patched production module without treating test code as production."""

from typing import Any

from core_engine.patchers.contracts import patch_outcome_contract_error
from core_engine.verifiers.contracts import Finding, SolverResult
from local.patching.patch_evaluation import PatchEvaluation


def target_module_security_assessment(
    evaluation: PatchEvaluation,
) -> dict[str, Any]:
    """Return a fail-closed target-module result; never upgrade project completeness."""

    if not isinstance(evaluation, PatchEvaluation):
        raise ValueError("Expected a PatchEvaluation contract.")
    outcome = evaluation.outcome
    contract_error = patch_outcome_contract_error(outcome)
    if contract_error is not None:
        raise ValueError(f"Invalid patch outcome: {contract_error}")
    proposal = outcome.proposal
    result = outcome.attempts[-1].reverification_result
    patched_sha256 = outcome.attempts[-1].patched_snapshot.sha256
    module_id = proposal.module_id
    reasons: list[str] = []
    module_coverage = tuple(
        item for item in result.family_coverage_results if item.module_id == module_id
    )
    if len(module_coverage) != 1:
        reasons.append("target_module_coverage_missing_or_duplicated")
    else:
        coverage = module_coverage[0]
        if coverage.source_sha256 != patched_sha256:
            reasons.append("target_module_source_identity_mismatch")
        if proposal.cwe_id not in coverage.cwe_ids:
            reasons.append("target_cwe_not_covered")
        if coverage.gaps:
            reasons.extend(
                f"target_module_gap:{gap.reason_code}" for gap in coverage.gaps
            )
    local_findings = (
        result.verification_result.findings
        if result.verification_result is not None
        else ()
    )
    surviving = [
        finding.finding_id
        for finding in tuple(local_findings) + tuple(result.findings)
        if finding.cwe_id == proposal.cwe_id
        and (
            finding.evidence.module_id
            if isinstance(finding, Finding)
            else finding.evidence.sink_module_id
        )
        == module_id
    ]
    if surviving:
        reasons.append("target_module_finding_survived")
    if result.verification_result is not None:
        for rule in result.verification_result.rule_evaluations:
            if rule.rule_id == proposal.rule_id and any(
                item.solver_result is SolverResult.UNKNOWN
                for item in rule.constraint_evaluations
            ):
                reasons.append("target_rule_solver_unknown")
    if any(
        item.rule_id == proposal.rule_id
        and (
            item.path_evaluation.solver_result is SolverResult.UNKNOWN
            or item.violation_evaluation.solver_result is SolverResult.UNKNOWN
        )
        for item in result.candidate_evaluations
    ):
        reasons.append("target_rule_solver_unknown")
    return {
        "status": "passed" if not reasons else "inconclusive",
        "module_id": module_id,
        "cwe_id": proposal.cwe_id,
        "finding_id": proposal.finding_id,
        "patched_source_sha256": patched_sha256,
        "surviving_finding_ids": sorted(surviving),
        "reasons": sorted(set(reasons)),
        "project_execution_status": result.execution_status.value,
        "project_completeness": result.completeness.value,
        "claim_boundary": (
            "This assesses only the patched production module and nominated CWE; "
            "it does not turn unrelated project limitations into COMPLETE."
        ),
    }
