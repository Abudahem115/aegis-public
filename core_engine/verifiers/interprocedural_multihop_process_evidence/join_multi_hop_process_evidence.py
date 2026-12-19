"""Public entry point joining multi-hop taint flows to process execution evidence."""

from ..interprocedural_multihop import ProjectMultiHopTaint
from ..process_execution import ModuleProcessExecution
from .multi_hop_process_join_bridge import MultiHopProcessJoinBridge
from .multi_hop_process_join_result import MultiHopProcessJoinResult


def join_multi_hop_process_evidence(
    multi_hop_taint: ProjectMultiHopTaint,
    process_executions: tuple[ModuleProcessExecution, ...],
) -> MultiHopProcessJoinResult:
    """Join terminal multi-hop taint flows to their exact matching process invocations."""

    return MultiHopProcessJoinBridge(multi_hop_taint, process_executions).build()
