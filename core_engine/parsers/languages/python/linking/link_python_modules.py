"""Build the first deterministic multi-file Python call graph."""

from ....foundation import LanguageId
from ....limits import MAX_PROJECT_SOURCE_BYTES, MAX_PROJECT_SOURCES
from ....linking import CallGraph, ProjectModule
from ....validate_project_limits import validate_project_limits
from .build_python_module_index import build_python_module_index
from .resolve_python_call import resolve_python_call
from .validate_python_project_modules import validate_python_project_modules


def link_python_modules(modules: tuple[ProjectModule, ...]) -> CallGraph:
    """Link all calls against explicit project module identities."""

    canonical_modules = validate_python_project_modules(modules)
    validate_project_limits(
        len(canonical_modules),
        sum(
            module.parsed_module.span.end_byte - module.parsed_module.span.start_byte
            for module in canonical_modules
        ),
        MAX_PROJECT_SOURCES,
        MAX_PROJECT_SOURCE_BYTES,
    )
    modules_by_id = {
        project_module.module_id: project_module for project_module in canonical_modules
    }
    indexes_by_id = {
        project_module.module_id: build_python_module_index(project_module)
        for project_module in canonical_modules
    }
    edges = tuple(
        resolve_python_call(
            project_module,
            call,
            modules_by_id,
            indexes_by_id[project_module.module_id],
        )
        for project_module in canonical_modules
        for call in project_module.parsed_module.calls
    )
    return CallGraph(
        language_id=LanguageId.PYTHON,
        module_ids=tuple(modules_by_id),
        edges=edges,
    )
