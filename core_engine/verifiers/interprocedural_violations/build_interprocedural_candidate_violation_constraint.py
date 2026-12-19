"""General fail-closed composition of one interprocedural candidate-violation constraint."""

from dataclasses import replace

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import ConstraintEvaluation, ConstraintKind, SolverResult
from ..data_flow import ModuleDataFlow
from ..interprocedural_constraints import (
    InterproceduralCandidatePathConstraint,
    validate_interprocedural_candidate_path_constraint,
)
from ..interprocedural_neutralization import (
    InterproceduralNeutralizationEvaluation,
    validate_interprocedural_neutralization_evaluation,
)
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..neutralization import CommandExecutionContext, NeutralizationOutcome
from .constants import (
    INTERPROCEDURAL_VIOLATION_CONSTRAINT_SCHEMA_VERSION,
    INTERPROCEDURAL_VIOLATION_ENCODING_PROFILE,
    INTERPROCEDURAL_VIOLATION_LIMITATIONS,
)
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)
from .interprocedural_candidate_violation_constraint_id import (
    interprocedural_candidate_violation_constraint_id,
)
from .validate_interprocedural_candidate_violation_constraint import (
    validate_interprocedural_candidate_violation_constraint,
)


def build_interprocedural_candidate_violation_constraint(
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
    path_constraint: InterproceduralCandidatePathConstraint,
    path_evaluation: ConstraintEvaluation,
    neutralization_evaluation: InterproceduralNeutralizationEvaluation,
) -> InterproceduralCandidateViolationConstraint:
    """Compose decided upstream semantics and preserve every UNKNOWN."""

    if not isinstance(path_evaluation, ConstraintEvaluation):
        raise VerifierContractError("Path evaluation is not a contract value.")
    if not isinstance(path_constraint, InterproceduralCandidatePathConstraint):
        raise VerifierContractError("Path constraint is not a contract value.")
    if not isinstance(
        neutralization_evaluation, InterproceduralNeutralizationEvaluation
    ):
        raise VerifierContractError(
            "Neutralization evaluation is not a contract value."
        )
    if not isinstance(candidate, InterproceduralRuleCandidate):
        raise VerifierContractError(
            "Candidate is not an interprocedural rule contract value."
        )
    validate_interprocedural_candidate_path_constraint(
        path_constraint,
        graph,
        data_flow,
        result,
        candidate,
    )
    validate_interprocedural_neutralization_evaluation(
        neutralization_evaluation,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    unsupported: list[str] = []
    if path_evaluation.solver_result is SolverResult.UNKNOWN:
        unsupported.append("path_feasibility_unknown")
    if neutralization_evaluation.outcome is NeutralizationOutcome.UNKNOWN:
        unsupported.append("neutralization_unknown")
    unsupported_reasons = tuple(sorted(unsupported))
    violation_predicate_value = (
        None
        if unsupported_reasons
        else neutralization_evaluation.outcome
        is not NeutralizationOutcome.EFFECTIVE_FOR_CONTEXT
    )
    provisional = InterproceduralCandidateViolationConstraint(
        constraint_schema_version=INTERPROCEDURAL_VIOLATION_CONSTRAINT_SCHEMA_VERSION,
        constraint_id="",
        constraint_kind=ConstraintKind.CANDIDATE_RULE_VIOLATION,
        encoding_profile=INTERPROCEDURAL_VIOLATION_ENCODING_PROFILE,
        rule_id=candidate.rule_id,
        rule_version=candidate.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=candidate.evidence.process_module_id,
        function_definition_id=candidate.evidence.multi_hop_flow.sink_definition_id,
        source_sha256=path_constraint.source_sha256,
        path_constraint=path_constraint,
        path_evaluation=path_evaluation,
        neutralization_evaluation=neutralization_evaluation,
        violation_predicate_value=violation_predicate_value,
        unsupported_reasons=unsupported_reasons,
        limitations=INTERPROCEDURAL_VIOLATION_LIMITATIONS,
    )
    constraint = replace(
        provisional,
        constraint_id=interprocedural_candidate_violation_constraint_id(provisional),
    )
    validate_interprocedural_candidate_violation_constraint(
        constraint,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    return constraint
