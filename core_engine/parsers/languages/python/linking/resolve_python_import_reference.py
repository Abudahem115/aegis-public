"""Resolve one visible Python import binding to a project definition."""

from collections.abc import Mapping

from ....ir import ImportReference
from ....linking import (
    CallResolutionReason,
    ProjectModule,
)
from .python_import_resolution import PythonImportResolution
from .resolve_python_module_path import resolve_python_module_path
from .top_level_definition_locations import top_level_definition_locations


def resolve_python_import_reference(
    source_module: ProjectModule,
    reference: ImportReference,
    target_path: tuple[str, ...],
    modules_by_id: Mapping[str, ProjectModule],
) -> PythonImportResolution:
    """Resolve only direct project-module and top-level-definition call shapes."""

    if reference.imported_name == "*":
        return PythonImportResolution(
            candidates=(),
            success_reason=None,
            failure_reason=CallResolutionReason.WILDCARD_IMPORT_UNSUPPORTED,
        )
    absolute_module_path = resolve_python_module_path(
        source_module,
        reference.module_path,
    )
    if absolute_module_path is None:
        return PythonImportResolution(
            candidates=(),
            success_reason=None,
            failure_reason=CallResolutionReason.RELATIVE_IMPORT_BEYOND_ROOT,
        )

    target_module_id: str
    target_definition_name: str
    success_reason: CallResolutionReason
    if reference.imported_name is None:
        module_parts = tuple(absolute_module_path.split("."))
        if reference.local_name == module_parts[0]:
            if target_path[: len(module_parts)] != module_parts:
                return PythonImportResolution(
                    candidates=(),
                    success_reason=None,
                    failure_reason=CallResolutionReason.UNSUPPORTED_TARGET_SHAPE,
                )
            remaining_path = target_path[len(module_parts) :]
        else:
            remaining_path = target_path[1:]
        if len(remaining_path) != 1:
            return PythonImportResolution(
                candidates=(),
                success_reason=None,
                failure_reason=CallResolutionReason.UNSUPPORTED_TARGET_SHAPE,
            )
        target_module_id = absolute_module_path
        target_definition_name = remaining_path[0]
        success_reason = CallResolutionReason.IMPORTED_MODULE_DEFINITION
    elif len(target_path) == 1:
        target_module_id = absolute_module_path
        target_definition_name = reference.imported_name
        success_reason = CallResolutionReason.IMPORTED_DEFINITION
    else:
        target_module_id = f"{absolute_module_path}.{reference.imported_name}"
        if len(target_path) != 2:
            return PythonImportResolution(
                candidates=(),
                success_reason=None,
                failure_reason=CallResolutionReason.UNSUPPORTED_TARGET_SHAPE,
            )
        target_definition_name = target_path[1]
        success_reason = CallResolutionReason.IMPORTED_MODULE_DEFINITION

    target_module = modules_by_id.get(target_module_id)
    if target_module is None:
        return PythonImportResolution(
            candidates=(),
            success_reason=None,
            failure_reason=CallResolutionReason.EXTERNAL_MODULE,
        )
    candidates = top_level_definition_locations(
        target_module,
        target_definition_name,
    )
    if not candidates:
        return PythonImportResolution(
            candidates=(),
            success_reason=None,
            failure_reason=CallResolutionReason.MISSING_PROJECT_DEFINITION,
        )
    return PythonImportResolution(
        candidates=candidates,
        success_reason=success_reason,
        failure_reason=None,
    )
