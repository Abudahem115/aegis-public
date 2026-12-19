"""Compute Python lexical visibility through named and anonymous scopes."""

from .....exceptions import InvalidProjectModuleError
from ....ir import ScopeOwnership, ScopeOwnershipKind, SymbolKind
from .python_module_index import PythonModuleIndex


def python_scope_chain(
    scope: ScopeOwnership,
    module_index: PythonModuleIndex,
) -> tuple[ScopeOwnership, ...]:
    """Return lexical scopes from nearest outward, ending at the module."""

    definitions = module_index.definitions_by_id
    anonymous_scopes = module_index.anonymous_scopes_by_id
    module_scope = ScopeOwnership(
        kind=ScopeOwnershipKind.MODULE,
        definition_id=None,
        scope_id=None,
    )
    if scope.kind is ScopeOwnershipKind.DEFERRED:
        return ()

    current = scope
    chain: list[ScopeOwnership] = []
    seen: set[tuple[str, str | None, str | None]] = set()
    is_first = True
    while True:
        key = (current.kind.value, current.definition_id, current.scope_id)
        if key in seen:
            raise InvalidProjectModuleError(
                "Invalid scope ownership graph.",
                f"Cycle detected at {key!r}.",
            )
        seen.add(key)
        if current.kind is ScopeOwnershipKind.MODULE:
            if current.definition_id is not None or current.scope_id is not None:
                raise InvalidProjectModuleError(
                    "Invalid module scope ownership.",
                    "Module-owned facts cannot carry scope identifiers.",
                )
            chain.append(module_scope)
            return tuple(chain)
        if current.kind is ScopeOwnershipKind.ANONYMOUS:
            scope_id = current.scope_id
            if (
                current.definition_id is not None
                or scope_id is None
                or scope_id not in anonymous_scopes
            ):
                raise InvalidProjectModuleError(
                    "Invalid anonymous scope ownership.",
                    f"Unknown anonymous scope {current.scope_id!r}.",
                )
            chain.append(current)
            current = anonymous_scopes[scope_id].parent_scope
            is_first = False
            continue
        if current.kind is not ScopeOwnershipKind.DEFINITION:
            raise InvalidProjectModuleError(
                "Invalid scope ownership kind.",
                f"Cannot follow {current.kind!r}.",
            )
        definition_id = current.definition_id
        if (
            current.scope_id is not None
            or definition_id is None
            or definition_id not in definitions
        ):
            raise InvalidProjectModuleError(
                "Invalid definition scope ownership.",
                f"Unknown definition {current.definition_id!r}.",
            )
        definition = definitions[definition_id]
        if is_first or definition.kind is not SymbolKind.CLASS:
            chain.append(current)
        current = (
            ScopeOwnership(
                kind=ScopeOwnershipKind.DEFINITION,
                definition_id=definition.parent_definition_id,
                scope_id=None,
            )
            if definition.parent_definition_id is not None
            else module_scope
        )
        is_first = False
