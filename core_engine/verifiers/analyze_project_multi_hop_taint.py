"""General language-neutral orchestrator for project multi-hop interprocedural taint analysis."""

from ..exceptions import VerifierContractError
from ..parsers import LanguageId
from .interprocedural import InterproceduralFlow
from .interprocedural_multihop import (
    ProjectMultiHopTaint,
    validate_project_multi_hop_taint,
)
from .interprocedural_return import ProjectReturnBindings
from .interprocedural_return_taint import ProjectInterproceduralReturnTaint
from .interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
)
from .languages.python import build_python_project_multi_hop_taint
from .semantic_readiness import ModuleSemanticReadiness
from .taint import TaintPolicy


def analyze_project_multi_hop_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    caller_taint: ProjectInterproceduralTaint,
    return_bindings: ProjectReturnBindings,
    return_taint: ProjectInterproceduralReturnTaint,
    interprocedural_flows: InterproceduralFlow,
    readiness_map: dict[str, ModuleSemanticReadiness],
    language_id: LanguageId,
    policy: TaintPolicy,
) -> ProjectMultiHopTaint:
    """Analyze multi-hop interprocedural taint propagation across project call chains."""

    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId member.")

    if language_id is not LanguageId.PYTHON:
        raise VerifierContractError(
            f"Multi-hop interprocedural analysis not implemented for {language_id.value}."
        )

    result = build_python_project_multi_hop_taint(
        inputs=inputs,
        caller_taint=caller_taint,
        return_bindings=return_bindings,
        return_taint=return_taint,
        interprocedural_flows=interprocedural_flows,
        readiness_map=readiness_map,
        policy=policy,
    )

    validate_project_multi_hop_taint(result)
    return result
