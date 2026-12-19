"""Build the one shared `finally` block every way out of a `try` flows through.

`finally` runs after fallthrough, after `return`, and after any raise, caught or
not. The CFG keys syntax facts to nodes by span, so the block cannot be copied
once per way out; it is built once and every way out enters it:

- fallthrough from the body and from each handler enters directly;
- every node built inside the body, the dispatches and the handlers gets an
  EXCEPT transfer to a catch-all dispatch spanning the `finally` keyword, as
  does the last handler's unmatched transfer. That covers a raise anywhere and
  also a `return`, whose own node is one of those nodes: the EXCEPT edge
  carries the state before the node, which for a return is the state the
  `finally` actually sees.

The catch-all's matched transfer enters the block. Its unmatched transfer
never runs, and goes to a re-raise that skips the block. That path only
reaches the function exit and adds nothing a sink can see.

The block's exits meet at a join spanning the clause. The join both continues
after the statement and re-raises to the function exit, so a path that entered
by raising may continue and one that fell through may re-raise. That merge adds
paths and never removes one, which is the direction a fail-closed verifier may
err in.
"""

from tree_sitter import Node

from ....exceptions import CFGConstructionError
from ....parsers.languages.python.source_span_from_node import source_span_from_node
from ...cfg import CFGEdgeKind, CFGNodeKind
from .append_python_cfg_edge import append_python_cfg_edge
from .append_python_cfg_node import append_python_cfg_node
from .connect_python_pending_edges import connect_python_pending_edges
from .python_cfg_builder_state import PythonCFGBuilderState
from .python_pending_edge import PythonPendingEdge


def build_python_finally_clause(
    state: PythonCFGBuilderState,
    try_node: Node,
    clause: Node,
    first_guarded_node: int,
    fallthrough: tuple[PythonPendingEdge, ...],
    unmatched: tuple[PythonPendingEdge, ...],
) -> tuple[PythonPendingEdge, ...]:
    """Route every way out of the try through the block, then continue or re-raise."""

    from .build_python_block import build_python_block

    blocks = [child for child in clause.children if child.type == "block"]
    if not clause.children or len(blocks) != 1:
        raise CFGConstructionError(
            "Pinned Python grammar returned a malformed finally clause.",
            f"Byte: {clause.start_byte}.",
        )
    guarded_node_ids = tuple(value.node_id for value in state.nodes[first_guarded_node:])
    catch_all_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.EXCEPT_DISPATCH,
        source_span_from_node(clause.children[0]),
    )
    for guarded_node_id in guarded_node_ids:
        append_python_cfg_edge(state, guarded_node_id, catch_all_node_id, CFGEdgeKind.EXCEPT)
    connect_python_pending_edges(state, unmatched, catch_all_node_id)
    reraise_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.RAISE,
        source_span_from_node(try_node),
    )
    append_python_cfg_edge(state, catch_all_node_id, reraise_node_id, CFGEdgeKind.FALSE)
    append_python_cfg_edge(state, reraise_node_id, state.exit_node_id, CFGEdgeKind.RAISE)
    block_exits = build_python_block(
        state,
        blocks[0],
        (*fallthrough, PythonPendingEdge(catch_all_node_id, CFGEdgeKind.TRUE)),
    )
    if not block_exits:
        return ()
    join_node_id = append_python_cfg_node(
        state,
        CFGNodeKind.STATEMENT,
        source_span_from_node(clause),
    )
    connect_python_pending_edges(state, block_exits, join_node_id)
    append_python_cfg_edge(state, join_node_id, reraise_node_id, CFGEdgeKind.NORMAL)
    return (PythonPendingEdge(join_node_id, CFGEdgeKind.NORMAL),)
