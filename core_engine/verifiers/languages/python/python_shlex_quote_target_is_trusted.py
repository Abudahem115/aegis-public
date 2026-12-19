"""Conservative static identity check for the reviewed shlex.quote target."""

from ....parsers import ProjectModule, ScopeOwnershipKind, SymbolBindingKind
from ...rules import RuleCandidate


def python_shlex_quote_target_is_trusted(
    module: ProjectModule,
    candidate: RuleCandidate,
) -> bool:
    """Require a visible canonical import and reject lexical shlex rebinding."""

    visible_scope_kinds = {ScopeOwnershipKind.MODULE, ScopeOwnershipKind.DEFINITION}
    imports = tuple(
        reference
        for reference in module.parsed_module.imports
        if reference.module_path == "shlex"
        and reference.imported_name is None
        and reference.local_name == "shlex"
        and reference.scope.kind in visible_scope_kinds
        and (
            reference.scope.kind is ScopeOwnershipKind.MODULE
            or reference.scope.definition_id == candidate.function_definition_id
        )
    )
    if not imports:
        return False
    conflicting_imports = tuple(
        reference
        for reference in module.parsed_module.imports
        if (
            (
                reference.local_name == "shlex"
                and not (
                    reference.module_path == "shlex" and reference.imported_name is None
                )
            )
            or reference.imported_name == "*"
        )
        and reference.scope.kind in visible_scope_kinds
        and (
            reference.scope.kind is ScopeOwnershipKind.MODULE
            or reference.scope.definition_id == candidate.function_definition_id
        )
    )
    if conflicting_imports:
        return False
    conflicting_bindings = tuple(
        binding
        for binding in module.parsed_module.bindings
        if (
            (
                binding.name == "shlex"
                and binding.kind
                in {
                    SymbolBindingKind.PARAMETER,
                    SymbolBindingKind.WRITE,
                    SymbolBindingKind.GLOBAL_DIRECTIVE,
                    SymbolBindingKind.NONLOCAL_DIRECTIVE,
                }
            )
            or binding.kind is SymbolBindingKind.DYNAMIC_NAMESPACE
        )
        and binding.scope.kind in visible_scope_kinds
        and (
            binding.scope.kind is ScopeOwnershipKind.MODULE
            or binding.scope.definition_id == candidate.function_definition_id
        )
    )
    return not conflicting_bindings
