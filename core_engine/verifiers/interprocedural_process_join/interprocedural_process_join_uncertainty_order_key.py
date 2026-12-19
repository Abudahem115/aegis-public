"""Deterministic sort key for InterproceduralProcessJoinUncertainty."""

from .interprocedural_process_join_uncertainty import (
    InterproceduralProcessJoinUncertainty,
)


def interprocedural_process_join_uncertainty_order_key(
    uncertainty: InterproceduralProcessJoinUncertainty,
) -> tuple[str, str, str]:
    """Sort by callee module, flow ID, reason."""

    return (
        uncertainty.callee_module_id,
        uncertainty.interprocedural_flow_id,
        uncertainty.reason,
    )
