"""Fail-closed validation for deterministic verification aggregation."""

import re

from ...parsers import LanguageId
from .analysis_bounds_sha256 import analysis_bounds_sha256
from .constraint_evaluation import ConstraintEvaluation
from .constraint_evaluation_order_key import constraint_evaluation_order_key
from .constraint_evaluation_sha256 import constraint_evaluation_sha256
from .constraint_kind import ConstraintKind
from .current_verification_aggregation_bounds import (
    current_verification_aggregation_bounds,
)
from .finding import Finding
from .finding_assessment_id import finding_assessment_id
from .finding_order_key import finding_order_key
from .finding_structure_contract_error import finding_structure_contract_error
from .rule_evaluation import RuleEvaluation
from .rule_evaluation_order_key import rule_evaluation_order_key
from .rule_evaluation_uncertainty_reasons import (
    rule_evaluation_uncertainty_reasons,
)
from .solver_limits import SolverLimits
from .solver_limits_contract_error import solver_limits_contract_error
from .solver_result import SolverResult
from .verification_constants import (
    RULE_EVALUATION_SCHEMA_VERSION,
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
    VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
    VERIFICATION_RESULT_LIMITATIONS,
    VERIFICATION_RESULT_SCHEMA_VERSION,
)
from .verification_execution_status import VerificationExecutionStatus
from .verification_execution_status_for_rules import (
    verification_execution_status_for_rules,
)
from .verification_limits import (
    MAX_CONSTRAINT_EVALUATIONS_PER_RULE,
    MAX_RULE_UNCERTAINTY_REASONS,
    MAX_VERIFICATION_CONSTRAINT_EVALUATIONS,
    MAX_VERIFICATION_FINDINGS,
    MAX_VERIFICATION_RULE_EVALUATIONS,
    MAX_VERIFICATION_TEXT_LENGTH,
    MAX_VERIFICATION_UNCERTAINTY_REASONS,
)
from .verification_result import VerificationResult
from .verification_result_id import verification_result_id
from .verification_uncertainty_reasons import verification_uncertainty_reasons


def verification_result_contract_error(result: object) -> str | None:
    """Return the first aggregation, ownership, or claim-boundary violation."""

    if not isinstance(result, VerificationResult):
        return f"Expected VerificationResult, got {type(result).__name__}."
    if (
        result.schema_version != VERIFICATION_RESULT_SCHEMA_VERSION
        or re.fullmatch(r"verification:[0-9a-f]{64}", result.result_id) is None
        or not isinstance(result.language_id, LanguageId)
        or not isinstance(result.execution_status, VerificationExecutionStatus)
        or result.limitations != VERIFICATION_RESULT_LIMITATIONS
    ):
        return "Verification result schema, language, status, or limitations differ."
    expected_bounds = current_verification_aggregation_bounds()
    if (
        result.aggregation_bounds_profile_id
        != VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID
        or result.aggregation_bounds_profile_version
        != VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION
        or result.aggregation_bounds != expected_bounds
        or result.aggregation_bounds_sha256
        != analysis_bounds_sha256(
            VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID,
            VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION,
            expected_bounds,
        )
    ):
        return "Verification aggregation bounds or digest differ from the profile."
    if (
        not isinstance(result.rule_evaluations, tuple)
        or not result.rule_evaluations
        or len(result.rule_evaluations) > MAX_VERIFICATION_RULE_EVALUATIONS
        or any(
            not isinstance(value, RuleEvaluation) for value in result.rule_evaluations
        )
    ):
        return "Rule evaluations must be a non-empty bounded tuple of contracts."
    total_constraints = 0
    total_rule_uncertainty_reasons = 0
    for rule in result.rule_evaluations:
        if (
            rule.rule_evaluation_schema_version != RULE_EVALUATION_SCHEMA_VERSION
            or not isinstance(rule.rule_id, str)
            or not rule.rule_id
            or "\x00" in rule.rule_id
            or len(rule.rule_id) > MAX_VERIFICATION_TEXT_LENGTH
            or not isinstance(rule.rule_version, str)
            or not rule.rule_version
            or "\x00" in rule.rule_version
            or len(rule.rule_version) > MAX_VERIFICATION_TEXT_LENGTH
            or not isinstance(rule.cwe_id, str)
            or re.fullmatch(r"CWE-[1-9][0-9]*", rule.cwe_id) is None
            or not isinstance(rule.execution_status, VerificationExecutionStatus)
            or not isinstance(rule.constraint_evaluations, tuple)
            or len(rule.constraint_evaluations) > MAX_CONSTRAINT_EVALUATIONS_PER_RULE
            or any(
                not isinstance(value, ConstraintEvaluation)
                for value in rule.constraint_evaluations
            )
            or not isinstance(rule.uncertainty_reasons, tuple)
            or len(rule.uncertainty_reasons) > MAX_RULE_UNCERTAINTY_REASONS
            or any(
                not isinstance(reason, str)
                or not reason
                or "\x00" in reason
                or len(reason) > MAX_VERIFICATION_TEXT_LENGTH
                for reason in rule.uncertainty_reasons
            )
        ):
            return "Verification result contains a malformed rule evaluation."
        total_constraints += len(rule.constraint_evaluations)
        if total_constraints > MAX_VERIFICATION_CONSTRAINT_EVALUATIONS:
            return "Verification result exceeds the aggregate constraint budget."
        total_rule_uncertainty_reasons += len(rule.uncertainty_reasons)
        if total_rule_uncertainty_reasons > MAX_VERIFICATION_UNCERTAINTY_REASONS:
            return "Verification result exceeds the aggregate uncertainty budget."
        for evaluation in rule.constraint_evaluations:
            evaluation_limits = SolverLimits(
                timeout_ms=evaluation.solver_timeout_ms,
                resource_limit=evaluation.solver_resource_limit,
            )
            if (
                not isinstance(evaluation.constraint_id, str)
                or not evaluation.constraint_id
                or "\x00" in evaluation.constraint_id
                or len(evaluation.constraint_id) > MAX_VERIFICATION_TEXT_LENGTH
                or not isinstance(evaluation.constraint_kind, ConstraintKind)
                or not isinstance(evaluation.encoding_profile, str)
                or not evaluation.encoding_profile
                or "\x00" in evaluation.encoding_profile
                or len(evaluation.encoding_profile) > MAX_VERIFICATION_TEXT_LENGTH
                or not isinstance(evaluation.solver_name, str)
                or not evaluation.solver_name
                or "\x00" in evaluation.solver_name
                or len(evaluation.solver_name) > MAX_VERIFICATION_TEXT_LENGTH
                or not isinstance(evaluation.solver_version, str)
                or not evaluation.solver_version
                or "\x00" in evaluation.solver_version
                or len(evaluation.solver_version) > MAX_VERIFICATION_TEXT_LENGTH
                or solver_limits_contract_error(evaluation_limits) is not None
                or not isinstance(evaluation.solver_result, SolverResult)
                or not isinstance(evaluation.formula_sha256, str)
                or re.fullmatch(r"[0-9a-f]{64}", evaluation.formula_sha256) is None
                or (
                    evaluation.reason is not None
                    and (
                        not isinstance(evaluation.reason, str)
                        or not evaluation.reason
                        or "\x00" in evaluation.reason
                        or len(evaluation.reason) > MAX_VERIFICATION_TEXT_LENGTH
                    )
                )
                or (
                    evaluation.solver_result is SolverResult.UNKNOWN
                    and evaluation.reason is None
                )
                or (
                    evaluation.solver_result is not SolverResult.UNKNOWN
                    and evaluation.reason is not None
                )
            ):
                return "Verification result contains a malformed constraint evaluation."
        if rule.constraint_evaluations != tuple(
            sorted(rule.constraint_evaluations, key=constraint_evaluation_order_key)
        ):
            return "Constraint evaluations must be in deterministic order."
        constraint_ids = tuple(
            value.constraint_id for value in rule.constraint_evaluations
        )
        if len(constraint_ids) != len(set(constraint_ids)):
            return "Constraint identifiers must be unique within one rule."
        if rule.uncertainty_reasons != tuple(
            sorted(set(rule.uncertainty_reasons))
        ) or rule.uncertainty_reasons != rule_evaluation_uncertainty_reasons(rule):
            return "Rule uncertainty must be unique, ordered, and preserve UNKNOWN."
        expected_unknown_reasons = tuple(
            sorted(
                f"constraint:{evaluation.constraint_id}:unknown:{evaluation.reason}"
                for evaluation in rule.constraint_evaluations
                if evaluation.solver_result is SolverResult.UNKNOWN
            )
        )
        if (
            rule.execution_status is VerificationExecutionStatus.COMPLETE
            and rule.uncertainty_reasons != expected_unknown_reasons
        ):
            return "A complete rule may contain only owned solver UNKNOWN reasons."
        if (
            rule.execution_status is not VerificationExecutionStatus.COMPLETE
            and not rule.uncertainty_reasons
        ):
            return "An incomplete rule must state at least one execution reason."
        if (
            rule.execution_status is VerificationExecutionStatus.NOT_RUN
            and rule.constraint_evaluations
        ):
            return "A rule that was not run cannot contain solver evaluations."
    if result.rule_evaluations != tuple(
        sorted(result.rule_evaluations, key=rule_evaluation_order_key)
    ):
        return "Rule evaluations must be in explicit deterministic order."
    rule_ids = tuple(value.rule_id for value in result.rule_evaluations)
    if len(rule_ids) != len(set(rule_ids)):
        return "Rule identifiers must be unique within one verification result."
    if (
        not isinstance(result.findings, tuple)
        or len(result.findings) > MAX_VERIFICATION_FINDINGS
        or any(not isinstance(value, Finding) for value in result.findings)
    ):
        return "Findings must be a bounded tuple of contract values."
    rules_by_id = {rule.rule_id: rule for rule in result.rule_evaluations}
    for finding in result.findings:
        finding_error = finding_structure_contract_error(finding)
        if finding_error is not None:
            return f"Verification result contains a malformed finding: {finding_error}"
        rule = rules_by_id.get(finding.rule_id)
        if (
            rule is None
            or finding.rule_version != rule.rule_version
            or finding.cwe_id != rule.cwe_id
            or finding.scope.language_id is not result.language_id
        ):
            return "Finding does not match its owned rule version, CWE, or language."
        matching_evaluations = tuple(
            evaluation
            for evaluation in rule.constraint_evaluations
            if evaluation.constraint_id == finding.assessment.constraint_id
        )
        if len(matching_evaluations) != 1:
            return "Finding does not reference exactly one owned evaluation."
        matching_evaluation = matching_evaluations[0]
        if (
            rule.execution_status
            not in {
                VerificationExecutionStatus.COMPLETE,
                VerificationExecutionStatus.PARTIAL,
            }
            or matching_evaluation.constraint_kind
            is not ConstraintKind.CANDIDATE_RULE_VIOLATION
            or matching_evaluation.solver_result is not SolverResult.SAT
            or finding.assessment.formula_sha256 != matching_evaluation.formula_sha256
            or finding.assessment.evaluation_sha256
            != constraint_evaluation_sha256(matching_evaluation)
            or finding.assessment.assessment_id
            != finding_assessment_id(
                matching_evaluation,
                finding.assessment.witness_id,
            )
            or finding.assessment.solver_name != matching_evaluation.solver_name
            or finding.assessment.solver_version != matching_evaluation.solver_version
            or finding.assessment.solver_timeout_ms
            != matching_evaluation.solver_timeout_ms
            or finding.assessment.solver_resource_limit
            != matching_evaluation.solver_resource_limit
        ):
            return "Finding requires one matching complete SAT violation evaluation."
    if result.findings != tuple(sorted(result.findings, key=finding_order_key)):
        return "Findings must be in explicit deterministic order."
    finding_ids = tuple(value.finding_id for value in result.findings)
    if len(finding_ids) != len(set(finding_ids)):
        return "Finding identifiers must be unique."
    required_finding_keys = {
        (rule.rule_id, rule.rule_version, rule.cwe_id, evaluation.constraint_id)
        for rule in result.rule_evaluations
        if rule.execution_status
        in {
            VerificationExecutionStatus.COMPLETE,
            VerificationExecutionStatus.PARTIAL,
        }
        for evaluation in rule.constraint_evaluations
        if evaluation.constraint_kind is ConstraintKind.CANDIDATE_RULE_VIOLATION
        and evaluation.solver_result is SolverResult.SAT
    }
    actual_finding_keys = {
        (
            finding.rule_id,
            finding.rule_version,
            finding.cwe_id,
            finding.assessment.constraint_id,
        )
        for finding in result.findings
    }
    if (
        len(actual_finding_keys) != len(result.findings)
        or actual_finding_keys != required_finding_keys
    ):
        return "Complete SAT violation evaluations and Findings must map one-to-one."
    if (
        not isinstance(result.uncertainty_reasons, tuple)
        or len(result.uncertainty_reasons) > MAX_VERIFICATION_UNCERTAINTY_REASONS
        or any(
            not isinstance(reason, str)
            or not reason
            or "\x00" in reason
            or len(reason) > MAX_VERIFICATION_TEXT_LENGTH
            for reason in result.uncertainty_reasons
        )
        or result.uncertainty_reasons
        != verification_uncertainty_reasons(result.rule_evaluations)
    ):
        return "Verification uncertainty is malformed or not canonically derived."
    if result.execution_status is not verification_execution_status_for_rules(
        result.rule_evaluations
    ):
        return "Verification execution status is not derived from rule execution."
    if result.result_id != verification_result_id(result):
        return "Verification result identity is inconsistent with owned outcomes."
    return None
