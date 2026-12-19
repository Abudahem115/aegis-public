"""Fail-closed contract verification for ProjectVerificationResult."""

import re

from ..contracts import (
    ConstraintEvaluation,
    SolverResult,
    VerificationExecutionStatus,
    VerificationResult,
    verification_result_contract_error,
)
from ..family_coverage import (
    PythonFamilyCoverageResult,
    python_family_coverage_result_contract_error,
    python_family_coverage_result_order_key,
)
from ..interprocedural_findings import InterproceduralFinding
from ..interprocedural_rules import InterproceduralRuleResult
from ..neutralization import NeutralizationOutcome
from .constants import PROJECT_VERIFICATION_SCHEMA_VERSION
from .interprocedural_candidate_evaluation import InterproceduralCandidateEvaluation
from .interprocedural_candidate_evaluation_order_key import (
    interprocedural_candidate_evaluation_order_key,
)
from .limits import (
    MAX_CANDIDATE_EVALUATIONS_PER_RESULT,
    MAX_FINDINGS_PER_RESULT,
    MAX_LIMITATIONS_PER_RESULT,
    MAX_RULE_RESULTS_PER_RESULT,
)
from .project_verification_completeness import ProjectVerificationCompleteness
from .project_verification_input import ProjectVerificationInput
from .project_verification_input_contract_error import (
    project_verification_input_contract_error,
)
from .project_verification_limitation import ProjectVerificationLimitation
from .project_verification_limitation_contract_error import (
    project_verification_limitation_contract_error,
)
from .project_verification_limitation_order_key import (
    project_verification_limitation_order_key,
)
from .project_verification_result import ProjectVerificationResult
from .project_verification_result_finding_order_key import (
    project_verification_result_finding_order_key,
)
from .project_verification_result_id import project_verification_result_id
from .project_verification_result_rule_result_order_key import (
    project_verification_result_rule_result_order_key,
)


def project_verification_result_contract_error(
    result: ProjectVerificationResult,
) -> str | None:
    """Validate ProjectVerificationResult invariants."""

    if not isinstance(result, ProjectVerificationResult):
        return f"Expected ProjectVerificationResult, got {type(result).__name__}."
    if result.result_schema_version != PROJECT_VERIFICATION_SCHEMA_VERSION:
        return (
            "ProjectVerificationResult.result_schema_version must be "
            f"'{PROJECT_VERIFICATION_SCHEMA_VERSION}'."
        )
    if not isinstance(result.result_id, str) or len(result.result_id) != 64:
        return "ProjectVerificationResult.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(result.config_id, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.config_id) is None
    ):
        return "ProjectVerificationResult.config_id must be a 64-character SHA-256 hex string."

    if not isinstance(result.project_input, ProjectVerificationInput):
        return "ProjectVerificationResult.project_input must be a ProjectVerificationInput."
    input_error = project_verification_input_contract_error(result.project_input)
    if input_error is not None:
        return f"ProjectVerificationResult has an invalid project_input: {input_error}"

    if result.multi_hop_result_id is not None and (
        not isinstance(result.multi_hop_result_id, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.multi_hop_result_id) is None
    ):
        return (
            "ProjectVerificationResult.multi_hop_result_id must be None or a "
            "64-character SHA-256 hex string."
        )

    if (
        not isinstance(result.rule_results, tuple)
        or len(result.rule_results) > MAX_RULE_RESULTS_PER_RESULT
        or any(
            not isinstance(r, InterproceduralRuleResult) for r in result.rule_results
        )
    ):
        return "ProjectVerificationResult.rule_results must be a bounded tuple."
    sorted_rule_results = tuple(
        sorted(
            result.rule_results, key=project_verification_result_rule_result_order_key
        )
    )
    if result.rule_results != sorted_rule_results:
        return "ProjectVerificationResult.rule_results must be explicitly ordered."
    rule_result_keys = tuple((r.rule_id, r.rule_version) for r in result.rule_results)
    if len(rule_result_keys) != len(set(rule_result_keys)):
        return "ProjectVerificationResult.rule_results must not contain duplicates."
    if (result.multi_hop_result_id is None) != (not result.rule_results):
        return (
            "ProjectVerificationResult.multi_hop_result_id must be present if "
            "and only if rule_results is non-empty."
        )

    if (
        not isinstance(result.candidate_evaluations, tuple)
        or len(result.candidate_evaluations) > MAX_CANDIDATE_EVALUATIONS_PER_RESULT
        or any(
            not isinstance(value, InterproceduralCandidateEvaluation)
            for value in result.candidate_evaluations
        )
    ):
        return (
            "ProjectVerificationResult.candidate_evaluations must be a bounded tuple."
        )
    sorted_evaluations = tuple(
        sorted(
            result.candidate_evaluations,
            key=interprocedural_candidate_evaluation_order_key,
        )
    )
    if result.candidate_evaluations != sorted_evaluations:
        return (
            "ProjectVerificationResult.candidate_evaluations must be "
            "explicitly ordered."
        )
    evaluation_candidate_ids = tuple(
        value.candidate_id for value in result.candidate_evaluations
    )
    if len(evaluation_candidate_ids) != len(set(evaluation_candidate_ids)):
        return (
            "ProjectVerificationResult.candidate_evaluations must not contain "
            "duplicate candidates."
        )
    for evaluation in result.candidate_evaluations:
        if not isinstance(evaluation.path_evaluation, ConstraintEvaluation) or (
            not isinstance(evaluation.violation_evaluation, ConstraintEvaluation)
        ):
            return (
                "ProjectVerificationResult.candidate_evaluations must carry "
                "ConstraintEvaluation solver outcomes."
            )
        if not isinstance(evaluation.neutralization_outcome, NeutralizationOutcome):
            return (
                "ProjectVerificationResult.candidate_evaluations must carry a "
                "NeutralizationOutcome member."
            )
        if not isinstance(evaluation.produced_finding, bool):
            return (
                "ProjectVerificationResult.candidate_evaluations.produced_finding "
                "must be a bool."
            )
        # A Finding exists only for a SAT violation constraint; the converse
        # need not hold, since SAT candidates can still be ruled ineligible.
        if evaluation.produced_finding and (
            evaluation.violation_evaluation.solver_result is not SolverResult.SAT
        ):
            return (
                "ProjectVerificationResult.candidate_evaluations cannot record a "
                "Finding for a non-SAT violation constraint."
            )
    if result.candidate_evaluations and not result.rule_results:
        return (
            "ProjectVerificationResult.candidate_evaluations requires non-empty "
            "rule_results."
        )
    classified_candidate_ids = {
        candidate.candidate_id
        for rule_result in result.rule_results
        for candidate in rule_result.candidates
    }
    if set(evaluation_candidate_ids) - classified_candidate_ids:
        return (
            "ProjectVerificationResult.candidate_evaluations must not contain "
            "candidates absent from rule_results."
        )
    rule_keys = {
        (rule_result.rule_id, rule_result.rule_version)
        for rule_result in result.rule_results
    }
    if any(
        (evaluation.rule_id, evaluation.rule_version) not in rule_keys
        for evaluation in result.candidate_evaluations
    ):
        return (
            "ProjectVerificationResult.candidate_evaluations must name a rule "
            "present in rule_results."
        )
    if (
        not isinstance(result.findings, tuple)
        or len(result.findings) > MAX_FINDINGS_PER_RESULT
        or any(not isinstance(f, InterproceduralFinding) for f in result.findings)
    ):
        return "ProjectVerificationResult.findings must be a bounded tuple."
    sorted_findings = tuple(
        sorted(result.findings, key=project_verification_result_finding_order_key)
    )
    if result.findings != sorted_findings:
        return "ProjectVerificationResult.findings must be explicitly ordered."
    finding_ids = tuple(f.finding_id for f in result.findings)
    if len(finding_ids) != len(set(finding_ids)):
        return "ProjectVerificationResult.findings must not contain duplicates."
    if result.findings and not result.rule_results:
        return "ProjectVerificationResult.findings requires non-empty rule_results."
    evaluated_candidate_ids = set(evaluation_candidate_ids)
    if any(
        finding.candidate_id not in evaluated_candidate_ids
        for finding in result.findings
    ):
        return (
            "ProjectVerificationResult.findings must each have a retained "
            "candidate evaluation."
        )

    if result.verification_result is not None:
        if not isinstance(result.verification_result, VerificationResult):
            return (
                "ProjectVerificationResult.verification_result must be None or "
                "a VerificationResult."
            )
        vr_error = verification_result_contract_error(result.verification_result)
        if vr_error is not None:
            return f"ProjectVerificationResult has an invalid verification_result: {vr_error}"

    if result.multi_hop_result_id is None and result.verification_result is None:
        return (
            "ProjectVerificationResult must carry at least one of an "
            "interprocedural or intraprocedural analysis."
        )

    if (
        not isinstance(result.family_coverage_results, tuple)
        or len(result.family_coverage_results) != len(result.project_input.modules)
        or any(
            not isinstance(value, PythonFamilyCoverageResult)
            for value in result.family_coverage_results
        )
        or result.family_coverage_results
        != tuple(
            sorted(
                result.family_coverage_results,
                key=python_family_coverage_result_order_key,
            )
        )
    ):
        return (
            "ProjectVerificationResult.family_coverage_results must contain "
            "one ordered result per project input module."
        )
    input_modules = {
        module.module_id: module for module in result.project_input.modules
    }
    for coverage in result.family_coverage_results:
        coverage_error = python_family_coverage_result_contract_error(coverage)
        if coverage_error is not None:
            return (
                "ProjectVerificationResult contains invalid family coverage: "
                f"{coverage_error}"
            )
        input_module = input_modules.get(coverage.module_id)
        if (
            input_module is None
            or input_module.source_sha256 != coverage.source_sha256
        ):
            return (
                "ProjectVerificationResult family coverage does not match the "
                "immutable project input."
            )
    if len({value.module_id for value in result.family_coverage_results}) != len(
        result.family_coverage_results
    ):
        return "ProjectVerificationResult family coverage modules must be unique."
    if len(
        {value.cwe_ids for value in result.family_coverage_results}
    ) != 1:
        return "ProjectVerificationResult family coverage CWE scope must be uniform."

    if (
        not isinstance(result.limitations, tuple)
        or len(result.limitations) > MAX_LIMITATIONS_PER_RESULT
        or any(
            not isinstance(value, ProjectVerificationLimitation)
            for value in result.limitations
        )
    ):
        return "ProjectVerificationResult.limitations must be a bounded tuple."
    for limitation in result.limitations:
        limitation_error = project_verification_limitation_contract_error(limitation)
        if limitation_error is not None:
            return f"ProjectVerificationResult contains an invalid limitation: {limitation_error}"
    sorted_limitations = tuple(
        sorted(result.limitations, key=project_verification_limitation_order_key)
    )
    if result.limitations != sorted_limitations:
        return "ProjectVerificationResult.limitations must be explicitly ordered."
    # Completeness, not just well-formedness. Without this, a retained UNSAT
    # record could be deleted and result_id recomputed, and the result would
    # still verify -- turning an explicit safe abstention back into the silent
    # absence this field exists to eliminate. Every classified candidate must
    # be accounted for: either it reached the solver (a retained evaluation)
    # or it was stopped before the solver ran (a candidate-scoped limitation
    # naming it).
    limited_candidate_ids = {
        limitation.candidate_id
        for limitation in result.limitations
        if limitation.candidate_id is not None
    }
    unaccounted = (
        classified_candidate_ids
        - set(evaluation_candidate_ids)
        - limited_candidate_ids
    )
    if unaccounted:
        return (
            "ProjectVerificationResult.candidate_evaluations must retain a "
            "solver decision for every classified candidate that was not "
            f"explicitly limited; {len(unaccounted)} are unaccounted for."
        )

    family_gap_reasons = {
        gap.reason_code
        for coverage in result.family_coverage_results
        for gap in coverage.gaps
    }
    family_limitation_reasons = {
        limitation.reason_code.removeprefix("family_coverage_")
        for limitation in result.limitations
        if limitation.reason_code.startswith("family_coverage_")
    }
    if family_gap_reasons != family_limitation_reasons:
        return (
            "ProjectVerificationResult family gaps and project limitations "
            "must account for the same reason set."
        )

    if not isinstance(result.completeness, ProjectVerificationCompleteness):
        return (
            "ProjectVerificationResult.completeness must be a "
            "ProjectVerificationCompleteness member."
        )
    if (result.completeness is ProjectVerificationCompleteness.COMPLETE) and (
        result.limitations
    ):
        return "ProjectVerificationResult cannot be COMPLETE while limitations exist."
    if not isinstance(result.execution_status, VerificationExecutionStatus):
        return (
            "ProjectVerificationResult.execution_status must be a "
            "VerificationExecutionStatus member."
        )

    expected_id = project_verification_result_id(
        result.result_schema_version,
        result.config_id,
        result.project_input,
        result.multi_hop_result_id,
        result.rule_results,
        result.candidate_evaluations,
        result.findings,
        result.verification_result,
        result.family_coverage_results,
        result.limitations,
        result.completeness,
        result.execution_status,
    )
    if result.result_id != expected_id:
        return (
            f"ProjectVerificationResult.result_id mismatch: "
            f"expected '{expected_id}', got '{result.result_id!r}'."
        )

    return None
