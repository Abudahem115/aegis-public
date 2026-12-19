"""Language-general deterministic verification-result aggregation boundary."""

from dataclasses import replace

from ..exceptions import VerifierContractError, VerifierResourceLimitError
from ..parsers import LanguageId
from .contracts import (
    ConstraintEvaluation,
    Finding,
    RuleEvaluation,
    VerificationResult,
    analysis_bounds_sha256,
    current_verification_aggregation_bounds,
    rule_evaluation_uncertainty_reasons,
    verification_execution_status_for_rules,
    verification_result_id,
    verification_uncertainty_reasons,
)
from .contracts.constraint_evaluation_order_key import (
    constraint_evaluation_order_key,
)
from .contracts.finding_order_key import finding_order_key
from .contracts.finding_structure_contract_error import (
    finding_structure_contract_error,
)
from .contracts.rule_evaluation_order_key import rule_evaluation_order_key
from .contracts.verification_constants import (
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
    VERIFICATION_RESULT_LIMITATIONS,
    VERIFICATION_RESULT_SCHEMA_VERSION,
)
from .contracts.verification_limits import (
    MAX_CONSTRAINT_EVALUATIONS_PER_RULE,
    MAX_RULE_UNCERTAINTY_REASONS,
    MAX_VERIFICATION_CONSTRAINT_EVALUATIONS,
    MAX_VERIFICATION_FINDINGS,
    MAX_VERIFICATION_RULE_EVALUATIONS,
    MAX_VERIFICATION_UNCERTAINTY_REASONS,
)
from .validate_verification_result import validate_verification_result


def aggregate_verification_result(
    language_id: LanguageId,
    rule_evaluations: tuple[RuleEvaluation, ...],
    findings: tuple[Finding, ...],
) -> VerificationResult:
    """Canonicalize owned local outcomes without producing a security verdict."""

    if not isinstance(language_id, LanguageId):
        raise VerifierContractError("Verification language is not a LanguageId.")
    if (
        not isinstance(rule_evaluations, tuple)
        or not rule_evaluations
        or any(not isinstance(value, RuleEvaluation) for value in rule_evaluations)
    ):
        raise VerifierContractError(
            "Verification aggregation requires a non-empty rule tuple."
        )
    if len(rule_evaluations) > MAX_VERIFICATION_RULE_EVALUATIONS:
        raise VerifierResourceLimitError(
            "Verification rule aggregation budget exceeded."
        )
    if not isinstance(findings, tuple) or any(
        not isinstance(value, Finding) for value in findings
    ):
        raise VerifierContractError("Verification findings are not a tuple of values.")
    if len(findings) > MAX_VERIFICATION_FINDINGS:
        raise VerifierResourceLimitError("Verification Finding budget exceeded.")
    total_constraints = 0
    total_uncertainty_reasons = 0
    canonical_rules: list[RuleEvaluation] = []
    for rule in rule_evaluations:
        if (
            not isinstance(rule.rule_id, str)
            or not isinstance(rule.rule_version, str)
            or not isinstance(rule.cwe_id, str)
            or not isinstance(rule.constraint_evaluations, tuple)
            or any(
                not isinstance(value, ConstraintEvaluation)
                for value in rule.constraint_evaluations
            )
            or not isinstance(rule.uncertainty_reasons, tuple)
            or any(not isinstance(reason, str) for reason in rule.uncertainty_reasons)
        ):
            raise VerifierContractError(
                "Verification aggregation received a malformed rule value."
            )
        if len(rule.constraint_evaluations) > MAX_CONSTRAINT_EVALUATIONS_PER_RULE:
            raise VerifierResourceLimitError(
                "Per-rule constraint aggregation budget exceeded."
            )
        if len(rule.uncertainty_reasons) > MAX_RULE_UNCERTAINTY_REASONS:
            raise VerifierResourceLimitError(
                "Per-rule uncertainty aggregation budget exceeded."
            )
        total_constraints += len(rule.constraint_evaluations)
        if total_constraints > MAX_VERIFICATION_CONSTRAINT_EVALUATIONS:
            raise VerifierResourceLimitError(
                "Verification constraint aggregation budget exceeded."
            )
        total_uncertainty_reasons += len(rule.uncertainty_reasons)
        if total_uncertainty_reasons > MAX_VERIFICATION_UNCERTAINTY_REASONS:
            raise VerifierResourceLimitError(
                "Verification uncertainty aggregation budget exceeded."
            )
        if any(
            not isinstance(evaluation.constraint_id, str)
            or not isinstance(evaluation.formula_sha256, str)
            for evaluation in rule.constraint_evaluations
        ):
            raise VerifierContractError(
                "Constraint ordering identity is malformed before aggregation."
            )
        canonical = replace(
            rule,
            constraint_evaluations=tuple(
                sorted(
                    rule.constraint_evaluations,
                    key=constraint_evaluation_order_key,
                )
            ),
        )
        canonical_reasons = rule_evaluation_uncertainty_reasons(canonical)
        if len(canonical_reasons) > MAX_RULE_UNCERTAINTY_REASONS:
            raise VerifierResourceLimitError(
                "Per-rule canonical uncertainty budget exceeded."
            )
        total_uncertainty_reasons += len(canonical_reasons) - len(
            rule.uncertainty_reasons
        )
        if total_uncertainty_reasons > MAX_VERIFICATION_UNCERTAINTY_REASONS:
            raise VerifierResourceLimitError(
                "Verification canonical uncertainty budget exceeded."
            )
        canonical_rules.append(
            replace(canonical, uncertainty_reasons=canonical_reasons)
        )
    ordered_rules = tuple(sorted(canonical_rules, key=rule_evaluation_order_key))
    for finding in findings:
        finding_error = finding_structure_contract_error(finding)
        if finding_error is not None:
            raise VerifierContractError(
                "Verification aggregation received a malformed Finding.",
                finding_error,
            )
    ordered_findings = tuple(sorted(findings, key=finding_order_key))
    aggregation_bounds = current_verification_aggregation_bounds()
    provisional = VerificationResult(
        schema_version=VERIFICATION_RESULT_SCHEMA_VERSION,
        result_id="",
        language_id=language_id,
        execution_status=verification_execution_status_for_rules(ordered_rules),
        rule_evaluations=ordered_rules,
        findings=ordered_findings,
        uncertainty_reasons=verification_uncertainty_reasons(ordered_rules),
        limitations=VERIFICATION_RESULT_LIMITATIONS,
        aggregation_bounds_profile_id=VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
        aggregation_bounds_profile_version=(
            VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION
        ),
        aggregation_bounds_sha256=analysis_bounds_sha256(
            VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
            VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
            aggregation_bounds,
        ),
        aggregation_bounds=aggregation_bounds,
    )
    result = replace(provisional, result_id=verification_result_id(provisional))
    validate_verification_result(result)
    return result
