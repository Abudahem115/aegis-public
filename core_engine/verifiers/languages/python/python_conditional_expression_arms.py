"""Decide which arms of a conditional expression contribute reads.

Every branch in a Python function becomes a CFG node and is answered by the
path formula -- every branch but this one. A conditional expression is a branch
written inside an expression, so walking it whole records the reads of both
arms as though both happen. For an over-approximating analysis that is the
usual trade. For one whose finding claims a *proven* route from a source to a
sink it is not, because the claim would rest on a branch nothing encoded:

    bar = "This_should_always_happen" if 7 * 18 + num > 200 else param

`num` is 106, the test is true, and `param` is never read. Recording it as read
puts attacker input into `bar` in a program where it cannot be.

So the test is decided here, with the same constant folding the path encoder
uses, and only the arm that runs contributes reads.

When it cannot be decided, both arms are walked -- and the flow is recorded as
incomplete only if the two arms read *different* names. That condition is the
whole point rather than a softening of it: a branch matters here exactly when
it changes which definitions reach the value. `f(a) if c else g(a)` reads `a`
either way and there is nothing to refuse; `"safe" if c else param` does not,
and refusing is the only honest answer. Reading the same names at different
spans is the same taint, which is the question this layer is asked.
"""

from tree_sitter import Node

from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...data_flow import UnsupportedDataFlow
from .python_constant_condition_value import python_constant_condition_value
from .python_data_flow_builder_state import PythonDataFlowBuilderState
from .python_expression_local_read_names import (
    python_expression_local_read_names,
)


def python_conditional_expression_arms(
    state: PythonDataFlowBuilderState,
    node: Node,
) -> list[Node]:
    """Return the subtrees whose reads happen, recording a refusal otherwise."""

    children = node.named_children
    if len(children) != 3:
        return list(children)
    consequence, condition, alternative = children
    decided = python_constant_condition_value(condition, state.constant_names)
    if decided is None:
        if python_expression_local_read_names(
            consequence, state.local_names
        ) != python_expression_local_read_names(alternative, state.local_names):
            state.unsupported.append(
                UnsupportedDataFlow(
                    "conditional_expression",
                    source_span_from_node(node),
                    (
                        "A conditional expression selects between two values "
                        "without a CFG branch, so no path formula decides "
                        "which reads happen."
                    ),
                )
            )
        return [consequence, condition, alternative]
    # The test itself runs either way, so its own reads are always real.
    return [condition, consequence if decided else alternative]

