"""Typed public trust boundary for interprocedural candidate-violation constraints."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..neutralization import CommandExecutionContext
from .interprocedural_candidate_violation_constraint import (
    InterproceduralCandidateViolationConstraint,
)
from .interprocedural_candidate_violation_constraint_contract_error import (
    interprocedural_candidate_violation_constraint_contract_error,
)


def validate_interprocedural_candidate_violation_constraint(
    constraint: InterproceduralCandidateViolationConstraint,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> None:
    """Raise a typed error when the composed violation constraint is malformed."""

    error = interprocedural_candidate_violation_constraint_contract_error(
        constraint,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural candidate violation constraint validation failed.",
            error,
        )
