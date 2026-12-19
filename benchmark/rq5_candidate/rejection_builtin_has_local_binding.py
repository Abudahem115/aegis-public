"""Reject source-local bindings that could replace the rejection builtin."""

import ast


def rejection_builtin_has_local_binding(content: bytes) -> bool:
    """Conservatively detect lexical int/builtins rebinding, not runtime patching."""

    try:
        tree = ast.parse(content)
    except (SyntaxError, ValueError):
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == "__builtins__":
            return True
        if (
            isinstance(node, ast.Name)
            and node.id == "int"
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            return True
        if isinstance(node, ast.arg) and node.arg == "int":
            return True
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
            and node.name == "int"
        ):
            return True
        if isinstance(node, ast.ExceptHandler) and node.name == "int":
            return True
        if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name == "int":
            return True
        if isinstance(node, ast.MatchMapping) and node.rest == "int":
            return True
        if isinstance(node, (ast.Import, ast.ImportFrom)) and any(
            alias.name == "*"
            or (alias.asname or alias.name.split(".")[0]) in {"int", "__builtins__"}
            for alias in node.names
        ):
            return True
    return False
