"""Inspect the nominated target, not an unrelated sink-shaped name."""

import ast

from .call_execution_scope import call_execution_scope
from .target_facts import TargetFacts


def target_call_facts(source: str, canonical_name: str) -> TargetFacts:
    """Resolve simple generated import spellings; refuse ambiguous targets."""

    if not isinstance(source, str) or len(source.encode("utf-8")) > 512 * 1024:
        raise ValueError("invalid or oversized corpus source")
    tree = ast.parse(source)
    compile(tree, "<corpus-structure-only>", "exec")
    parents = {
        child: parent
        for parent in ast.walk(tree)
        for child in ast.iter_child_nodes(parent)
    }
    imports: dict[str, str] = {}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            imports.update(
                {alias.asname or alias.name: alias.name for alias in statement.names}
            )
        elif isinstance(statement, ast.ImportFrom) and statement.level == 0:
            imports.update(
                {
                    alias.asname or alias.name: f"{statement.module}.{alias.name}"
                    for alias in statement.names
                }
            )
    targets: list[ast.Call] = []
    sources: list[ast.Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id == "input":
            sources.append(node)
        parts: list[str] = []
        function = node.func
        while isinstance(function, ast.Attribute):
            parts.insert(0, function.attr)
            function = function.value
        if not isinstance(function, ast.Name):
            continue
        parts.insert(0, imports.get(function.id, function.id))
        if ".".join(parts) == canonical_name:
            targets.append(node)
    if len(targets) != 1 or not sources:
        raise ValueError(
            "corpus requires exactly one nominated target and at least one input()"
        )
    target = targets[0]
    owner = call_execution_scope(target, parents)
    source_scopes = tuple(
        sorted({call_execution_scope(node, parents) or "<module>" for node in sources})
    )
    topology = (
        "module_target"
        if owner is None
        else "function_local"
        if source_scopes == (owner,)
        else "cross_function"
        if owner not in source_scopes
        else "mixed"
    )
    return TargetFacts(canonical_name, target.lineno, owner, source_scopes, topology)
