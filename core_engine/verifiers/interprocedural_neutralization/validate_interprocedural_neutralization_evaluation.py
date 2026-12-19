"""Typed public boundary for interprocedural neutralization evaluations."""

from ...exceptions import VerifierContractError
from ...parsers import ProjectModule
from ..cfg import ModuleCFG
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from ..neutralization import CommandExecutionContext
from .interprocedural_neutralization_evaluation import (
    InterproceduralNeutralizationEvaluation,
)
from .interprocedural_neutralization_evaluation_contract_error import (
    interprocedural_neutralization_evaluation_contract_error,
)


def validate_interprocedural_neutralization_evaluation(
    evaluation: InterproceduralNeutralizationEvaluation,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
    context: CommandExecutionContext,
) -> None:
    """Raise a typed error when neutralization output is malformed."""

    error = interprocedural_neutralization_evaluation_contract_error(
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
            "Interprocedural neutralization evaluation validation failed.",
            error,
        )
