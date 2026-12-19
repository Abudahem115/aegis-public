"""Decide whether one encoded path can carry a candidate's definitions.

A candidate is a *flow*, not a sink. Enumerating every route from the entry to
the call answers a weaker question -- can the sink be reached -- and a formula
built from those routes says SAT for a program where the sink runs and the
tainted assignment does not:

    if 7 * 42 - num > 200:
        bar = 'This_should_always_happen'
    else:
        bar = param
    eval(bar)

The constant selects the first arm. `eval` is reached; `bar = param` is not.
Both facts are true, and only a path that visits the assignment before the call
supports the finding.

Order matters as much as presence. A definition that appears after the sink on
a path is a later assignment to the same name, and reading it as the value the
sink received would be reversing the program.
"""

from itertools import pairwise

from .constraint_path import ConstraintPath


def path_carries_definitions_in_order(
    path: ConstraintPath,
    required_cfg_node_ids: tuple[str, ...],
) -> bool:
    """Return whether the path visits every required node, in order."""

    positions = tuple(
        path.cfg_node_ids.index(node_id)
        for node_id in required_cfg_node_ids
        if node_id in path.cfg_node_ids
    )
    if len(positions) != len(required_cfg_node_ids):
        return False
    return all(current >= previous for previous, current in pairwise(positions))
