"""Reconstruct a list, and keep only the ones every read of which is in range.

The reconstruction itself is `python_container_element_traces`; this is the
taint side's view of it. A read whose index names no element resolves to
nothing, and rather than resolve some reads of a name and not others, the whole
name falls back to the blob model -- credited with every value written into it
and never losing one, which is the safe direction for a store.

CWE-125 takes the opposite half of the same trace. A constant index outside a
list this reconstructed is a read that raises `IndexError` every time it runs,
and `python_out_of_range_index_reads` returns exactly those.
"""

from tree_sitter import Node

from .python_container_element_traces import python_container_element_traces


def python_indexed_container_elements(
    function_node: Node,
) -> dict[str, tuple[Node, ...]]:
    """Return name -> ordered elements for every list this can reconstruct."""

    return {
        name: trace.elements
        for name, trace in python_container_element_traces(function_node).items()
        if all(0 <= index < len(trace.elements) for index, _node in trace.reads)
    }
