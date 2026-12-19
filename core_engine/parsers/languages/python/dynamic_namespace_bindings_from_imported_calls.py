"""Recognize explicit calls to dangerous builtins imported under aliases."""

from ...ir import CallReference, ImportReference, SymbolBinding, SymbolBindingKind


def dynamic_namespace_bindings_from_imported_calls(
    imports: tuple[ImportReference, ...],
    calls: tuple[CallReference, ...],
) -> tuple[SymbolBinding, ...]:
    """Return conservative namespace hazards for direct builtins aliases."""

    dangerous_names = {"eval", "exec", "globals", "locals", "vars"}
    hazards: list[SymbolBinding] = []
    seen: set[tuple[int, int, object]] = set()
    for call in calls:
        target_path = call.target_path
        if target_path is None or not target_path or target_path[0] in dangerous_names:
            continue
        dangerous_call = False
        for reference in imports:
            if reference.module_path != "builtins":
                continue
            if (
                reference.imported_name in dangerous_names
                and reference.local_name == target_path[0]
                and len(target_path) == 1
            ):
                dangerous_call = True
                break
            if (
                reference.imported_name is None
                and reference.local_name == target_path[0]
                and len(target_path) == 2
                and target_path[1] in dangerous_names
            ):
                dangerous_call = True
                break
        key = (call.span.start_byte, call.span.end_byte, call.scope)
        if dangerous_call and key not in seen:
            seen.add(key)
            hazards.append(
                SymbolBinding(
                    name="*",
                    kind=SymbolBindingKind.DYNAMIC_NAMESPACE,
                    scope=call.scope,
                    span=call.span,
                )
            )
    return tuple(hazards)
