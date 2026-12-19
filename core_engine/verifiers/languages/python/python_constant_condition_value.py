"""Decide an `if` condition that depends on nothing but constants.

`None` means undecided, and undecided is the answer for almost every condition
a program contains. It is the answer this returns for anything reading a
parameter, a call, an attribute, or a name the function binds more than once.

What it decides is the shape the OWASP command-injection samples are built
from, where a literal assigned earlier in the same function settles the branch:

    TestParam = "This should never happen"
    if 'should' not in TestParam:
        bar = "Ifnot case passed"
    else:
        bar = param

The `if` is not a choice. The tainted arm is the one that runs, and refusing to
say so costs a detection. Written the other way round -- the *safe* arm
selected by the constant -- refusing costs a confident clear and risks a false
positive instead, because the tainted arm looks reachable when it is not. Both
errors come from the same silence.

A name is only read if its single binding **ends before the condition begins**.
A name read before its only assignment is an `UnboundLocalError`, not that
value, and folding it would be answering a question about a program that
raises.
"""

from tree_sitter import Node

from .python_constant_expression_value import (
    UNKNOWN,
    python_constant_expression_value,
)


def python_constant_condition_value(
    condition_node: Node,
    constant_names: dict[str, tuple[int, object]],
) -> bool | None:
    """Return the condition's truth value, or None when it is not decidable."""

    if not constant_names:
        return None
    visible = {
        name: value
        for name, (end_byte, value) in constant_names.items()
        if end_byte <= condition_node.start_byte
    }
    if not visible or condition_node.text is None:
        return None
    value = python_constant_expression_value(
        condition_node.text.decode("utf-8", "replace"), visible
    )
    if value is UNKNOWN:
        return None
    return bool(value)
