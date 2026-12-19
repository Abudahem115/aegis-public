"""Typed public boundary for neutralization evaluations."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ..taint import ModuleTaint
from .candidate_analysis_context import CandidateAnalysisContext
from .neutralization_evaluation import NeutralizationEvaluation
from .neutralization_evaluation_contract_error import (
    neutralization_evaluation_contract_error,
)


def validate_neutralization_evaluation(
    evaluation: NeutralizationEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
    context: CandidateAnalysisContext,
) -> None:
    """Raise a typed error when neutralization output is malformed."""

    error = neutralization_evaluation_contract_error(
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
            "Neutralization evaluation validation failed.",
            error,
        )
