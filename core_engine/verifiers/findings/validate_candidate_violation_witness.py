"""Typed public boundary for deterministic violation witnesses."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import ConstraintEvaluation
from ..data_flow import ModuleDataFlow
from ..neutralization import CandidateAnalysisContext
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from ..violations import CandidateViolationConstraint
from .candidate_violation_witness import CandidateViolationWitness
from .candidate_violation_witness_contract_error import (
    candidate_violation_witness_contract_error,
)


def validate_candidate_violation_witness(
    witness: CandidateViolationWitness,
    constraint: CandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> None:
    """Raise a typed error when a witness is malformed or inconsistent."""

    error = candidate_violation_witness_contract_error(
        witness,
        constraint,
        evaluation,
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
            "Candidate violation witness validation failed.",
            error,
        )
