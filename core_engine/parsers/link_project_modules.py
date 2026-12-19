"""Language-neutral project linker orchestration."""

from ..exceptions import AEGisBaseException, InvalidProjectModuleError
from .foundation import LanguageId
from .limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from .linking import CallGraph, ProjectModule, validate_call_graph
from .parsed_module_contract_error import parsed_module_contract_error
from .registry import LanguageRegistry, get_language_plugin
from .validate_project_limits import validate_project_limits


def link_project_modules(
    modules: tuple[ProjectModule, ...],
    language_id: LanguageId,
    registry: LanguageRegistry,
    *,
    max_modules: int = MAX_PROJECT_SOURCES,
    max_total_bytes: int = MAX_PROJECT_SOURCE_BYTES,
) -> CallGraph:
    """Select a linker explicitly and verify its language provenance."""

    if not isinstance(language_id, LanguageId):
        raise TypeError("language_id must be a LanguageId")
    if not isinstance(registry, LanguageRegistry):
        raise TypeError("registry must be a LanguageRegistry")
    if not isinstance(modules, tuple):
        raise TypeError("modules must be a tuple of ProjectModule values")
    if any(not isinstance(module, ProjectModule) for module in modules):
        raise TypeError("every module must be a ProjectModule")
    for module in modules:
        if (
            not isinstance(module.module_id, str)
            or not module.module_id
            or "\x00" in module.module_id
        ):
            raise InvalidProjectModuleError(
                "Project link input contains an invalid module ID.",
                f"Got {module.module_id!r}.",
            )
        contract_error = parsed_module_contract_error(
            module.parsed_module,
            language_id,
        )
        if contract_error is not None:
            raise InvalidProjectModuleError(
                "Project link input contains invalid common IR.",
                f"Module {module.module_id!r}: {contract_error}",
            )
    validate_project_limits(
        len(modules),
        sum(
            module.parsed_module.span.end_byte - module.parsed_module.span.start_byte
            for module in modules
        ),
        max_modules,
        max_total_bytes,
    )
    if any(module.parsed_module.language_id is not language_id for module in modules):
        raise InvalidProjectModuleError(
            "Project link input mixes language identities.",
            f"Every module must declare {language_id.value}.",
        )
    plugin = get_language_plugin(registry, language_id)
    if not plugin.capabilities.supports_linking:
        raise InvalidProjectModuleError(
            "Language plugin does not support project linking.",
            f"Language: {language_id.value}.",
        )
    try:
        graph = plugin.link(modules)
    except AEGisBaseException:
        raise
    except Exception as error:
        raise InvalidProjectModuleError(
            "Language plugin failed unexpectedly while linking.",
            f"Language: {language_id.value}; error: {type(error).__name__}: {error}",
        ) from error
    validate_call_graph(graph, modules, language_id)
    return graph
