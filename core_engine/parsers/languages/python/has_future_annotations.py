"""Detect the module-level postponed-annotations future feature."""

from ...ir import ImportReference, ScopeOwnershipKind


def has_future_annotations(imports: tuple[ImportReference, ...]) -> bool:
    """Return whether ``from __future__ import annotations`` is active."""

    return any(
        reference.module_path == "__future__"
        and reference.imported_name == "annotations"
        and reference.scope.kind is ScopeOwnershipKind.MODULE
        for reference in imports
    )
