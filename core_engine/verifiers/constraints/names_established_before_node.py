"""Which of a candidate's values a condition could already be guarding.

A condition that reads a name the taint travels in is not automatically a
guard on it. Both of these read one, and they are opposite programs:

    for name in request.form.keys():
        if "target" in request.form.getlist(name):
            param = name              # the condition creates the flow

    if '../' in bar:
        return                        # the condition guards the sink
    open(f'files/{bar}')

In the first, the tainted assignment only happens when the condition is true,
so treating the condition as a free boolean says exactly what is true: the arm
exists and the flow through it is real. In the second, `bar` already holds the
value by the time the condition runs, so a free boolean would assert the
guarded arm is reachable -- which is the one thing a rejection guard exists to
make untrue.

The difference is order, and order comes from the paths rather than from the
source text: a condition can only guard a value that some route to the sink
established before reaching it. That is what this computes.
"""

from ..cfg import CFGEdge


def names_established_before_node(
    paths: tuple[tuple[CFGEdge, ...], ...],
    entry_node_id: str,
    condition_node_id: str,
    names_by_cfg_node_id: dict[str, frozenset[str]],
) -> frozenset[str]:
    """Return the names some path defines before reaching the condition."""

    established: set[str] = set()
    for path_edges in paths:
        node_ids = (entry_node_id, *(edge.target_node_id for edge in path_edges))
        try:
            condition_index = node_ids.index(condition_node_id)
        except ValueError:
            continue
        for node_id in node_ids[:condition_index]:
            established.update(names_by_cfg_node_id.get(node_id, ()))
    return frozenset(established)
