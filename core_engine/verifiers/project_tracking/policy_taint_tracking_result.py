"""Immutable policy-isolated tracing evidence, never a security verdict."""

from dataclasses import dataclass

from ..interprocedural_multihop import MultiHopFlow, ProjectMultiHopTaint
from ..interprocedural_return_taint import ProjectInterproceduralReturnTaint
from ..interprocedural_taint import ProjectInterproceduralTaint
from ..taint import TaintPolicy


@dataclass(frozen=True, slots=True)
class PolicyTaintTrackingResult:
    """Keep transport observations separate from the originally requested sinks.

    Transport targets include resolved project calls, not additional security
    sinks. Raw intermediate flows are retained for audit but only terminal_flows
    match the requested policy's sinks. All operand indices remain tracing facts;
    a rule-specific security bridge must select dangerous argument positions.
    """

    policy: TaintPolicy
    transport_policy: TaintPolicy
    forward_taint: ProjectInterproceduralTaint
    return_taint: ProjectInterproceduralReturnTaint
    multi_hop: ProjectMultiHopTaint
    terminal_flows: tuple[MultiHopFlow, ...]
