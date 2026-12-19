"""Typed public boundary for deterministic interprocedural violation witnesses."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import ConstraintEvaluation
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint
from ..neutralization import CommandExecutionContext
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_candidate_violation_witness_contract_error import (
    interprocedural_candidate_violation_witness_contract_error,
)


def validate_interprocedural_candidate_violation_witness(
    witness: InterproceduralCandidateViolationWitness,
    constraint: InterproceduralCandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> None:
    """Raise a typed error when a witness is malformed or inconsistent."""

    error = interprocedural_candidate_violation_witness_contract_error(
        witness,
        constraint,
        evaluation,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural candidate violation witness validation failed.",
            error,
        )
