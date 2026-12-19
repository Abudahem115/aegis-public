"""Fail-closed validation for composed candidate-violation constraints."""

import re

from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..constraints import (
    CandidatePathConstraint,
    candidate_path_constraint_contract_error,
    path_constraint_evaluation_contract_error,
)
from ..contracts import (
    ConstraintEvaluation,
    ConstraintKind,
    SolverLimits,
    SolverResult,
    solver_limits_contract_error,
)
from ..data_flow import ModuleDataFlow
from ..neutralization import (
    CodeExecutionContext,
    CommandExecutionContext,
    CredentialMaterialContext,
    FilesystemPathContext,
    HtmlOutputContext,
    ImportSearchPathContext,
    NeutralizationEvaluation,
    NeutralizationOutcome,
    RandomnessQualityContext,
    ResourceLifetimeContext,
    SequenceBoundsContext,
    SqlExecutionContext,
    VariableBindingContext,
    neutralization_evaluation_contract_error,
)
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from .candidate_violation_constraint import CandidateViolationConstraint
from .candidate_violation_constraint_id import candidate_violation_constraint_id
from .constants import (
    CANDIDATE_VIOLATION_CONSTRAINT_SCHEMA_VERSION,
    CANDIDATE_VIOLATION_ENCODING_PROFILE,
    CANDIDATE_VIOLATION_LIMITATIONS,
)


def candidate_violation_constraint_contract_error(
    constraint: object,
    module: object,
    graph: object,
    data_flow: object,
    module_taint: object,
    rule: object,
    rule_result: object,
    candidate: object,
    context: object,
) -> str | None:
    """Return the first composition, provenance, or semantic violation."""

    if not isinstance(constraint, CandidateViolationConstraint):
        return (
            f"Expected CandidateViolationConstraint, got {type(constraint).__name__}."
        )
    if not isinstance(module, ProjectModule):
        return f"Expected ProjectModule, got {type(module).__name__}."
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(module_taint, ModuleTaint):
        return f"Expected ModuleTaint, got {type(module_taint).__name__}."
    if not isinstance(rule, TaintRuleDefinition):
        return f"Expected TaintRuleDefinition, got {type(rule).__name__}."
    if not isinstance(rule_result, TaintRuleResult):
        return f"Expected TaintRuleResult, got {type(rule_result).__name__}."
    if not isinstance(candidate, RuleCandidate):
        return f"Expected RuleCandidate, got {type(candidate).__name__}."
    if not isinstance(
        context,
        (
            CommandExecutionContext,
            CodeExecutionContext,
            SqlExecutionContext,
            FilesystemPathContext,
            RandomnessQualityContext,
            HtmlOutputContext,
            ImportSearchPathContext,
            CredentialMaterialContext,
            ResourceLifetimeContext,
            SequenceBoundsContext,
            VariableBindingContext,
        ),
    ):
        return f"Expected supported analysis context, got {type(context).__name__}."
    if not isinstance(constraint.path_constraint, CandidatePathConstraint):
        return "Violation constraint path provenance is malformed."
    if not isinstance(constraint.path_evaluation, ConstraintEvaluation):
        return "Violation constraint path evaluation is malformed."
    if not isinstance(
        constraint.neutralization_evaluation,
        NeutralizationEvaluation,
    ):
        return "Violation constraint neutralization provenance is malformed."
    path_error = candidate_path_constraint_contract_error(
        constraint.path_constraint,
        graph,
        data_flow,
        rule_result,
        candidate,
    )
    if path_error is not None:
        return f"Supplied path constraint is invalid: {path_error}"
    neutralization_error = neutralization_evaluation_contract_error(
        constraint.neutralization_evaluation,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    if neutralization_error is not None:
        return f"Supplied neutralization evaluation is invalid: {neutralization_error}"
    path_evaluation = constraint.path_evaluation
    path_constraint = constraint.path_constraint
    path_limits = SolverLimits(
        timeout_ms=path_evaluation.solver_timeout_ms,
        resource_limit=path_evaluation.solver_resource_limit,
    )
    limits_error = solver_limits_contract_error(path_limits)
    if limits_error is not None:
        return f"Supplied path evaluation limits are invalid: {limits_error}"
    path_evaluation_error = path_constraint_evaluation_contract_error(
        path_evaluation,
        path_constraint,
        path_limits,
        path_evaluation.solver_name,
        path_evaluation.solver_version,
    )
    if path_evaluation_error is not None:
        return f"Supplied path evaluation is invalid: {path_evaluation_error}"
    neutralization = constraint.neutralization_evaluation
    if (
        constraint.constraint_schema_version
        != CANDIDATE_VIOLATION_CONSTRAINT_SCHEMA_VERSION
        or constraint.constraint_kind is not ConstraintKind.CANDIDATE_RULE_VIOLATION
        or constraint.encoding_profile != CANDIDATE_VIOLATION_ENCODING_PROFILE
        or not isinstance(constraint.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", constraint.source_sha256) is None
        or constraint.rule_id != candidate.rule_id
        or constraint.rule_version != candidate.rule_version
        or constraint.candidate_id != candidate.candidate_id
        or constraint.module_id != candidate.module_id
        or constraint.function_definition_id != candidate.function_definition_id
        or constraint.source_sha256 != path_constraint.source_sha256
        or constraint.source_sha256 != neutralization.source_sha256
        or path_evaluation.constraint_id != path_constraint.constraint_id
        or neutralization.rule_id != constraint.rule_id
        or neutralization.rule_version != constraint.rule_version
        or neutralization.candidate_id != constraint.candidate_id
        or neutralization.module_id != constraint.module_id
        or neutralization.function_definition_id != constraint.function_definition_id
        or constraint.constraint_id != candidate_violation_constraint_id(constraint)
    ):
        return "Violation constraint identity, schema, or provenance is malformed."
    if constraint.limitations != CANDIDATE_VIOLATION_LIMITATIONS:
        return "Violation constraint limitations must be exact and ordered."
    expected_unsupported: list[str] = []
    if path_evaluation.solver_result is SolverResult.UNKNOWN:
        expected_unsupported.append("path_feasibility_unknown")
    if neutralization.outcome is NeutralizationOutcome.UNKNOWN:
        expected_unsupported.append("neutralization_unknown")
    expected_reasons = tuple(sorted(expected_unsupported))
    if (
        not isinstance(constraint.unsupported_reasons, tuple)
        or constraint.unsupported_reasons != expected_reasons
    ):
        return "Violation constraint UNKNOWN propagation is malformed."
    if expected_reasons:
        if constraint.violation_predicate_value is not None:
            return "An unsupported composition must not expose a partial formula."
        return None
    expected_predicate = (
        neutralization.outcome is not NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
    )
    if (
        not isinstance(constraint.violation_predicate_value, bool)
        or constraint.violation_predicate_value is not expected_predicate
    ):
        return "Violation predicate does not match neutralization semantics."
    return None
