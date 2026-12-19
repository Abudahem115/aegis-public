"""Fail-closed contract verification for InterproceduralProcessJoinUncertainty."""

from .interprocedural_process_join_uncertainty import (
    InterproceduralProcessJoinUncertainty,
)
from .limits import MAX_INTERPROCEDURAL_PROCESS_REASON_LENGTH


def interprocedural_process_join_uncertainty_contract_error(
    uncertainty: object,
) -> str | None:
    """Return the first contract violation on uncertainty, or None."""

    if not isinstance(uncertainty, InterproceduralProcessJoinUncertainty):
        return (
            "Expected InterproceduralProcessJoinUncertainty, "
            f"got {type(uncertainty).__name__}."
        )
    if (
        not isinstance(uncertainty.interprocedural_flow_id, str)
        or "\x00" in uncertainty.interprocedural_flow_id
    ):
        return "Process join uncertainty flow ID is malformed."
    if (
        not isinstance(uncertainty.callee_module_id, str)
        or not uncertainty.callee_module_id
        or "\x00" in uncertainty.callee_module_id
    ):
        return "Process join uncertainty callee module ID is malformed."
    if (
        not isinstance(uncertainty.reason, str)
        or not uncertainty.reason
        or "\x00" in uncertainty.reason
        or len(uncertainty.reason) > MAX_INTERPROCEDURAL_PROCESS_REASON_LENGTH
    ):
        return "Process join uncertainty reason is malformed or exceeds maximum length."
    return None
