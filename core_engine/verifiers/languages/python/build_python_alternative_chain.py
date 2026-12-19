"""Build source-ordered Python elif and else alternatives."""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_alternative_chain(
    state: PythonCFGBuilderState,
    alternatives: tuple[Node, ...],
    incoming: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Build repeated grammar alternatives without dropping sibling else clauses."""

    from .build_python_block import build_python_block
    from .build_python_condition import build_python_condition

    branch_exits: list[PythonPendingEdge] = []
    current_false = incoming
    for index, current in enumerate(alternatives):
        remaining_count = len(alternatives) - index - 1
        if current.type == "elif_clause":
            condition = current.child_by_field_name("condition")
            consequence = current.child_by_field_name("consequence")
            if condition is None or consequence is None:
                raise CFGConstructionError(
                    "Pinned Python grammar omitted required elif fields.",
                    f"Byte: {current.start_byte}.",
                )
            condition_exits = build_python_condition(
                state,
                condition,
                current_false,
            )
            branch_exits.extend(
                build_python_block(
                    state,
                    consequence,
                    condition_exits.true,
                )
            )
            current_false = condition_exits.false
            continue
        if current.type == "else_clause":
            if remaining_count:
                raise CFGConstructionError(
                    "Pinned Python grammar placed an alternative after else.",
                    f"Remaining alternatives: {remaining_count}.",
                )
            body = current.child_by_field_name("body")
            if body is None:
                raise CFGConstructionError(
                    "Pinned Python grammar omitted the else-clause body.",
                    f"Byte: {current.start_byte}.",
                )
            return tuple(branch_exits) + build_python_block(
                state,
                body,
                current_false,
            )
        raise CFGConstructionError(
            "Pinned Python grammar returned an unsupported if alternative.",
            f"Node: {current.type}; byte: {current.start_byte}.",
        )
    return tuple(branch_exits) + current_false
