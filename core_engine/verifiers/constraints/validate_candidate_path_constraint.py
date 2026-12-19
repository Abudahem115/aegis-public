"""Typed public trust boundary for candidate path constraints."""

from ...exceptions import VerifierContractError
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..rules import RuleCandidate, TaintRuleResult
from .candidate_path_constraint import CandidatePathConstraint
from .candidate_path_constraint_contract_error import (
    candidate_path_constraint_contract_error,
)


def validate_candidate_path_constraint(
    constraint: CandidatePathConstraint,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
) -> None:
    """Raise a typed error when path IR or provenance is malformed."""

    error = candidate_path_constraint_contract_error(
        constraint,
        graph,
        data_flow,
        rule_result,
        candidate,
    )
    if error is not None:
        raise VerifierContractError(
            "Candidate path constraint validation failed.",
            error,
        )
