"""Decide whether one `try` statement is inside the modeled CFG slice.

The slice models `try` with one or more plain `except` clauses, typed or bare.
Everything else about exception syntax stays exactly as unsupported as it was
before the slice existed, and says which part it was:

- `else` runs only when the body completed. Modeling it without duplicating
  the clause per exit path merges paths that are not the same path, so it is
  refused rather than approximated.
- `finally` runs on every way out, including the uncaught one. It is modeled
  as one shared block that fallthrough, return and every raise flow through,
  and that both continues and re-raises. That merge only adds paths, which is
  the direction this analysis may err in. A `break`/`continue` that crosses
  the statement lands somewhere the shared block does not connect to, so it
  is refused (`python_try_statement_has_escaping_loop_jump`).
- `except ... as e` binds a name whose scope ends with the clause. The binding
  is modeled when the name occurs nowhere else in the function
  (`python_except_alias_is_contained`), because only then is the implicit
  deletion at the end of the clause unobservable. Any other alias is refused.
- `except*` splits an exception group across clauses, so more than one handler
  can run for one raise. The single-handler chain the builder emits would be
  wrong.

None of these appeared in the sink-bearing functions of the first external
corpus slice: 134 `try` statements, every one with exactly one plain handler.
The six-category slice added path traversal, where `except IOError as e` is
the common shape, which is why the contained alias is now modeled.
"""

from tree_sitter import Node

from .python_except_alias_is_contained import python_except_alias_is_contained
from .python_try_statement_has_escaping_loop_jump import (
    python_try_statement_has_escaping_loop_jump,
)


def python_try_statement_unsupported_kind(node: Node) -> str | None:
    """Return the unsupported syntax kind, or None when the shape is modeled."""

    if node.child_by_field_name("body") is None:
        return "try_statement"
    handlers = 0
    has_finally = False
    for child in node.children:
        if child.type == "else_clause":
            return "try_statement_else_clause"
        if child.type == "finally_clause":
            if python_try_statement_has_escaping_loop_jump(node):
                return "try_statement_finally_clause"
            has_finally = True
            continue
        if child.type == "except_group_clause":
            return "try_statement_except_group"
        if child.type != "except_clause":
            continue
        handlers += 1
        value = child.child_by_field_name("value")
        if (
            value is not None
            and value.type == "as_pattern"
            and not python_except_alias_is_contained(child)
        ):
            return "try_statement_except_alias"
        kinds = [grandchild.type for grandchild in child.children]
        if "*" in kinds:
            return "try_statement_except_group"
        if "block" not in kinds:
            return "try_statement"
    if handlers == 0 and not has_finally:
        return "try_statement"
    return None
