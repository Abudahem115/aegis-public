"""General fail-closed boundary for one-hop interprocedural taint."""

from ..exceptions import AEGisBaseException, VerifierContractError, VerifierError
from ..parsers import CallGraph, LanguageId
from .contracts.interprocedural_taint_bridge_plugin import (
    InterproceduralTaintBridgePlugin,
)
from .interprocedural import InterproceduralFlow
from .interprocedural_taint import (
    InterproceduralTaintModuleInput,
    ProjectInterproceduralTaint,
    validate_interprocedural_taint_inputs,
    validate_project_interprocedural_taint,
)
from .taint import TaintPolicy


def analyze_project_interprocedural_taint(
    inputs: tuple[InterproceduralTaintModuleInput, ...],
    graph: CallGraph,
    interprocedural_flow: InterproceduralFlow,
    selected_binding_ids: tuple[str, ...],
    policy: TaintPolicy,
    language_id: LanguageId,
    plugin: InterproceduralTaintBridgePlugin,
) -> ProjectInterproceduralTaint:
    """Propagate proven caller taint across explicitly selected bindings."""

    validate_interprocedural_taint_inputs(
        inputs,
        graph,
        interprocedural_flow,
        selected_binding_ids,
        policy,
        language_id,
    )
    if not isinstance(plugin, InterproceduralTaintBridgePlugin) and not (
        getattr(plugin, "language_id", None) is language_id
        and callable(getattr(plugin, "analyze_interprocedural_taint", None))
    ):
        raise VerifierContractError(
            "Interprocedural taint plugin does not implement the required contract."
        )
    try:
        plugin_language_id = plugin.language_id
    except Exception as error:
        raise VerifierContractError(
            "Interprocedural taint plugin language identity could not be read.",
            f"{type(error).__name__}: {error}",
        ) from error
    if plugin_language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural taint plugin language does not match the selection."
        )
    try:
        result = plugin.analyze_interprocedural_taint(
            inputs,
            graph,
            interprocedural_flow,
            selected_binding_ids,
            policy,
        )
    except AEGisBaseException:
        raise
    except Exception as error:
        raise VerifierError(
            "Language interprocedural taint analysis failed unexpectedly.",
            f"{type(error).__name__}: {error}",
        ) from error
    validate_project_interprocedural_taint(
        result,
        inputs,
        graph,
        interprocedural_flow,
        policy,
    )
    if result.language_id is not language_id:
        raise VerifierContractError(
            "Interprocedural taint plugin returned the wrong language identity."
        )
    return result
