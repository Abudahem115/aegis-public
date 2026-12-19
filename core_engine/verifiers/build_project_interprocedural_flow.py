"""General fail-closed interprocedural argument binding boundary."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import CallGraph, LanguageId
from .contracts import InterproceduralFlowPlugin
from .interprocedural import (
    InterproceduralFlow,
    InterproceduralModuleInput,
    validate_interprocedural_flow,
    validate_interprocedural_inputs,
)


def build_project_interprocedural_flow(
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    language_id: LanguageId,
    plugin: InterproceduralFlowPlugin,
) -> InterproceduralFlow:
    """Map resolved call arguments through an explicit language plugin."""

    validate_interprocedural_inputs(inputs, graph, language_id)
    if not isinstance(plugin, InterproceduralFlowPlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "build_interprocedural_flow", None))
    ):
        raise VerifierContractError(
            "Interprocedural plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Interprocedural plugin language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural plugin language does not match the selected language."
        )
    try:
        result = plugin.build_interprocedural_flow(inputs, graph)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language interprocedural mapping failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_interprocedural_flow(result, inputs, graph)
    if result.language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural plugin returned the wrong language identity."
        )
    return result
