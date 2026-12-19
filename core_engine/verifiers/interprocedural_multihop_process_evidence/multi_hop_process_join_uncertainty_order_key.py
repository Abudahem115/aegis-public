"""Deterministic sort key for MultiHopProcessJoinUncertainty."""

from .multi_hop_process_join_uncertainty import MultiHopProcessJoinUncertainty


def multi_hop_process_join_uncertainty_order_key(
    uncertainty: MultiHopProcessJoinUncertainty,
) -> tuple[str, str, str]:
    """Sort key for MultiHopProcessJoinUncertainty."""

    return (
        uncertainty.multi_hop_flow_id,
        uncertainty.reason.value,
        uncertainty.uncertainty_id,
    )
