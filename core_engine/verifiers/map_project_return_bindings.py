"""Top-level verifier orchestrator for project return bindings mapping."""

from ..exceptions import VerifierContractError
from ..parsers import CallGraph, LanguageId
from .interprocedural import InterproceduralModuleInput
from .interprocedural_return import ProjectReturnBindings
from .languages.python.build_python_project_return_bindings import (
    build_python_project_return_bindings,
)


def map_project_return_bindings(
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    language_id: LanguageId,
) -> ProjectReturnBindings:
    """Map project return sites to caller call edges for the target language."""

    if language_id is LanguageId.PYTHON:
        return build_python_project_return_bindings(inputs, graph)
    raise VerifierContractError(
        f"Unsupported language for return binding mapping: {language_id}."
    )
