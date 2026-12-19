"""Decide statically which arm of a `match` statement runs, or refuse.

A `match` was modeled once with a predicate-free dispatch and reverted: the
external corpus pairs samples that differ only in which arm the subject selects
(`guess = "ABC"[0]` versus `"ABC"[1]`), so leaving every arm feasible reported
the safe twin of each vulnerable sample (docs/benchmarks/match-is-not-a-cfg-gap-2026-09-06.md).
The control transfers were never the hard part; the subject's value was.

The value is decided by the same machinery the constant-branch selection uses,
so there is one definition of "known constant" in the engine:
`python_function_constant_names` admits only names the whole function binds
once, with the byte their binding ends, and `python_constant_expression_value`
evaluates the subject with Python's own operators or returns UNKNOWN.

Patterns are accepted only when every case is a string or integer literal, a
`|` of them, or `_`, with no guard. A literal pattern compares with `==`, which
is what Python's `match` does for these literal kinds. The result is
`(True, index)` for the arm that runs, `(True, None)` when no arm matches, and
`(False, None)` whenever the subject or any pattern is not decided -- in which
case the statement stays unsupported exactly as before.
"""

from tree_sitter import Node

from .python_constant_expression_value import (
    UNKNOWN,
    python_constant_expression_value,
)
from .python_function_constant_names import python_function_constant_names


def python_match_selected_case(node: Node) -> tuple[bool, int | None]:
    """Return whether the arm is decided, and which arm runs."""

    undecided: tuple[bool, int | None] = (False, None)
    subject = node.child_by_field_name("subject")
    body = node.child_by_field_name("body")
    scope = node.parent
    while scope is not None and scope.type != "function_definition":
        scope = scope.parent
    if subject is None or body is None or scope is None or subject.text is None:
        return undecided
    known = {
        name: value
        for name, (end_byte, value) in python_function_constant_names(scope).items()
        if end_byte <= node.start_byte
    }
    subject_value = python_constant_expression_value(subject.text.decode("utf-8"), known)
    if subject_value is UNKNOWN or type(subject_value) not in {str, int}:
        return undecided
    cases = [child for child in body.named_children if child.type == "case_clause"]
    if not cases or len(cases) != body.named_child_count:
        return undecided
    selected: int | None = None
    for position, case in enumerate(cases):
        patterns = [child for child in case.named_children if child.type == "case_pattern"]
        if case.child_by_field_name("guard") is not None or len(patterns) != 1:
            return undecided
        pattern = patterns[0]
        if pattern.named_child_count == 0 and any(child.type == "_" for child in pattern.children):
            matched = True
        else:
            inner = pattern.named_children[0] if pattern.named_child_count == 1 else None
            if inner is None:
                return undecided
            alternatives = list(inner.named_children) if inner.type == "union_pattern" else [inner]
            matched = False
            for alternative in alternatives:
                if alternative.type not in {"string", "integer"} or alternative.text is None:
                    return undecided
                literal = python_constant_expression_value(alternative.text.decode("utf-8"), {})
                if literal is UNKNOWN or type(literal) not in {str, int}:
                    return undecided
                matched = matched or literal == subject_value
        if matched and selected is None:
            selected = position
    return (True, selected)
