"""Typed public boundary for candidate-violation constraints."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..neutralization import CandidateAnalysisContext
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from .candidate_violation_constraint import CandidateViolationConstraint
from .candidate_violation_constraint_contract_error import (
    candidate_violation_constraint_contract_error,
)


def validate_candidate_violation_constraint(
    constraint: CandidateViolationConstraint,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> None:
    """Raise a typed error when composition or provenance is malformed."""

    error = candidate_violation_constraint_contract_error(
        constraint,
        module,
        graph,
        data_flow,
        module_taint,
        rule,
        rule_result,
        candidate,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Candidate violation constraint validation failed.",
            error,
        )
