"""Typed public trust boundary for interprocedural candidate path constraints."""

from ...exceptions import VerifierContractError
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from .interprocedural_candidate_path_constraint import (
    InterproceduralCandidatePathConstraint,
)
from .interprocedural_candidate_path_constraint_contract_error import (
    interprocedural_candidate_path_constraint_contract_error,
)


def validate_interprocedural_candidate_path_constraint(
    constraint: InterproceduralCandidatePathConstraint,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
) -> None:
    """Raise a typed error when path IR or provenance is malformed."""

    error = interprocedural_candidate_path_constraint_contract_error(
        constraint,
        graph,
        data_flow,
        result,
        candidate,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural candidate path constraint validation failed.",
            error,
        )
