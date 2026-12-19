"""Typed public validation boundary for one candidate-local finding."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..contracts import ConstraintEvaluation, Finding
from ..data_flow import ModuleDataFlow
from ..neutralization import CandidateAnalysisContext
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from ..violations import CandidateViolationConstraint
from .candidate_finding_contract_error import candidate_finding_contract_error
from .candidate_violation_witness import CandidateViolationWitness


def validate_candidate_finding(
    finding: Finding,
    constraint: CandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    witness: CandidateViolationWitness,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> None:
    """Raise a typed error when local finding eligibility or data is invalid."""

    error = candidate_finding_contract_error(
        finding,
        constraint,
        evaluation,
        witness,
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
            "Candidate finding validation failed.",
            error,
        )
