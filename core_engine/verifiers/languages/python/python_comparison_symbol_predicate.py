"""Back `name == literal` with the definitions that reach the name.

Split out because a file here holds one function, and kept ahead of the opaque
encoding because it says more: a symbol carries the definitions that reach the
name, so two occurrences of `bar == "x"` in one function are the same question
only when the same definitions reach them. An opaque boolean would equate them
by accident and claim a purity nobody proved.

Only `==` and `!=` against a literal. An ordering comparison against a literal
is not here because the symbol would be lying about what it stands for: `n > 5`
and `n > 9` are different questions about the same name, and the semantic key
would have to model the order to keep them apart.
"""

from tree_sitter import Node

from ....parsers.languages.python.node_text import node_text
from ...data_flow import FunctionDataFlow
from .python_boolean_symbol_predicate import python_boolean_symbol_predicate
from .python_path_predicate_fact import PythonPathPredicateFact

_LITERAL_TYPES = frozenset({"true", "false", "none", "integer", "float", "string"})
_NAME_TYPES = frozenset({"identifier", "keyword_identifier"})


def python_comparison_symbol_predicate(
    condition: Node,
    cfg_node_id: str,
    content: bytes,
    data_flow: FunctionDataFlow,
) -> PythonPathPredicateFact | None:
    """Return a definition-backed symbol for `name == literal`, or None."""

    if condition.type != "comparison_operator":
        return None
    named = tuple(condition.named_children)
    operators = tuple(child.type for child in condition.children if not child.is_named)
    if len(named) != 2 or len(operators) != 1 or operators[0] not in {"==", "!="}:
        return None
    if named[0].type in _NAME_TYPES and named[1].type in _LITERAL_TYPES:
        identifier, literal, position = named[0], named[1], "left"
    elif named[1].type in _NAME_TYPES and named[0].type in _LITERAL_TYPES:
        identifier, literal, position = named[1], named[0], "right"
    else:
        return None
    semantic_key = "|".join(
        (
            "comparison",
            position,
            operators[0],
            literal.type,
            node_text(literal, content),
        )
    )
    return python_boolean_symbol_predicate(
        identifier,
        cfg_node_id,
        semantic_key,
        data_flow,
    )
