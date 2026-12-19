"""Derive argument-transport observations without changing security sink roles."""

from dataclasses import replace

from ...parsers import CallGraph
from ..interprocedural import (
    InterproceduralFlow,
    InterproceduralModuleInput,
    call_edge_id,
)
from ..taint import TaintPolicy, taint_policy_sha256, validate_taint_policy


def build_transport_taint_policy(
    policy: TaintPolicy,
    inputs: tuple[InterproceduralModuleInput, ...],
    graph: CallGraph,
    flow: InterproceduralFlow,
) -> TaintPolicy:
    """Observe resolved argument boundaries as carriers, never guess unresolved calls.

    The original source targets are unchanged. The existing policy-size limit
    applies to the expanded target set: exceeding it raises, never truncates.
    """

    validate_taint_policy(policy)
    hashes = {item.module.module_id: item.snapshot.sha256 for item in inputs}
    edges = {call_edge_id(edge, hashes): edge for edge in graph.edges}
    carriers = {
        edges[binding.call_edge_id].call.target_path for binding in flow.bindings
    }
    targets = tuple(
        sorted(
            set(policy.sink_call_targets)
            | {target for target in carriers if target is not None}
        )
    )
    derived = replace(
        policy,
        policy_id=f"aegis.transport.{taint_policy_sha256(policy)}",
        policy_version="0.1.0",
        sink_call_targets=targets,
    )
    validate_taint_policy(derived)
    return derived
