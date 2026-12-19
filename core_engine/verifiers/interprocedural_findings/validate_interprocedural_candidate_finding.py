"""Typed public validation boundary for one interprocedural candidate-local finding."""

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
from .interprocedural_candidate_finding_contract_error import (
    interprocedural_candidate_finding_contract_error,
)
from .interprocedural_candidate_violation_witness import (
    InterproceduralCandidateViolationWitness,
)
from .interprocedural_finding import InterproceduralFinding


def validate_interprocedural_candidate_finding(
    finding: InterproceduralFinding,
    constraint: InterproceduralCandidateViolationConstraint,
    evaluation: ConstraintEvaluation,
    witness: InterproceduralCandidateViolationWitness,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> None:
    """Raise a typed error when local finding eligibility or data is invalid."""

    error = interprocedural_candidate_finding_contract_error(
        finding,
        constraint,
        evaluation,
        witness,
        module,
        graph,
        data_flow,
        result,
        candidate,
        context,
    )
    if error is not None:
        raise VerifierContractError(
            "Interprocedural candidate finding validation failed.",
            error,
        )
