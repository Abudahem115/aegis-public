"""Locate the executing function body, excluding defaults and decorators."""

import ast


def call_execution_scope(node: ast.Call, parents: dict[ast.AST, ast.AST]) -> str | None:
    child: ast.AST = node
    parent = parents.get(child)
    while parent is not None:
        if isinstance(parent, (ast.Lambda, ast.ClassDef)):
            raise ValueError(
                "lambda/class execution scope is not a supported corpus wrapper"
            )
        if (
            isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef))
            and child in parent.body
        ):
            return parent.name
        child, parent = parent, parents.get(parent)
    return None
