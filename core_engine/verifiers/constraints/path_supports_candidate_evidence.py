"""Select value-flow witnesses or, for a binding rule, absence witnesses."""

from ..cfg import CFGEdgeKind
from ..data_flow import DefinitionKind, FunctionDataFlow
from ..rules import RuleCandidate
from .constraint_path import ConstraintPath
from .path_carries_definitions_in_order import path_carries_definitions_in_order


def path_supports_candidate_evidence(
    path: ConstraintPath,
    flow: FunctionDataFlow,
    candidate: RuleCandidate,
) -> bool:
    """Require the candidate's actual property on this single copied path.

    A conditional binding is a discovery marker, not a tainted value that
    must execute. CWE-457 witnesses instead reach the read without completing
    any binding of that local. Exception and exhausted-iterator transfers do
    not commit the source node's bindings; reads occur before same-node writes.
    """
    definitions = {item.definition_id: item for item in flow.definitions}
    if any(key not in definitions for key in candidate.evidence_definition_ids):
        return False
    if candidate.cwe_id != "CWE-457":
        return path_carries_definitions_in_order(
            path,
            tuple(definitions[key].cfg_node_id for key in candidate.evidence_definition_ids),
        )
    if (
        candidate.source_target_path != ("<conditional-binding>", "value")
        or candidate.sink_target_path != ("<local-read>", "value")
        or candidate.sink_argument_index != 0
    ):
        return False
    uses = tuple(use for use in flow.uses if use.span == candidate.sink_span)
    if len(uses) != 1:
        return False
    # Where that use sits is not re-checked. The path contract already
    # requires the last node to be the sink node, and this use is the one
    # recorded at the candidate's sink span, so no input can tell the two
    # tests apart.
    name = uses[0].name
    # Kept although no test can break it, because this function is also a
    # contract: the neutralization slice already refuses a name with no
    # entry-unbound definition -- a parameter reassigned inside a branch is
    # the case -- so the witness check can never be the layer that catches
    # it. It states the property the witness is claiming rather than
    # relying on another layer having claimed it.
    if not any(
        d.name == name and d.kind is DefinitionKind.UNBOUND
        for d in flow.definitions
    ):
        return False
    # A path holds one more node than it holds edges, and `edge_kinds[i]`
    # is the edge *leaving* `cfg_node_ids[i]`. So the uneven zip is the
    # point: it pairs each node with how control left it, and drops the
    # last node -- the read itself -- which is right, because a read
    # happens before anything the same node would write.
    completed = {
        node_id
        for node_id, edge_kind in zip(
            path.cfg_node_ids, path.edge_kinds, strict=False
        )
        if edge_kind not in {CFGEdgeKind.EXCEPT, CFGEdgeKind.EXHAUSTED}
    }
    return not any(
        d.name == name
        and d.cfg_node_id in completed
        and d.kind not in {DefinitionKind.UNBOUND, DefinitionKind.CONTAINER_MUTATION}
        for d in flow.definitions
    )
