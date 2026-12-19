"""Top-level verifier orchestrator for return taint bridging."""

from ..exceptions import VerifierContractError
from ..parsers import CallGraph, LanguageId
from .interprocedural_return import ProjectReturnBindings
from .interprocedural_return_taint import ProjectInterproceduralReturnTaint
from .interprocedural_taint import InterproceduralTaintModuleInput
from .languages.python.build_python_project_return_taint import (
    build_python_project_return_taint,
)
from .taint import TaintPolicy


def bridge_interprocedural_return_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    return_bindings: ProjectReturnBindings,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
    language_id: LanguageId,
) -> ProjectInterproceduralReturnTaint:
    """Bridge return taint across procedure boundaries for the target language."""

    if language_id is LanguageId.PYTHON:
        return build_python_project_return_taint(
            inputs,
            graph,
            return_bindings,
            selected_binding_ids,
            policy,
        )
    raise VerifierContractError(
        f"Unsupported language for return taint bridge: {language_id}."
    )
