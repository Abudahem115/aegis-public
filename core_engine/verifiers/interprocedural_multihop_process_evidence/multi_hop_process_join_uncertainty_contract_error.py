"""Fail-closed contract verification for MultiHopProcessJoinUncertainty."""

from ...parsers import SourceSpan
from .multi_hop_process_join_uncertainty import MultiHopProcessJoinUncertainty
from .multi_hop_process_join_uncertainty_id import multi_hop_process_join_uncertainty_id
from .multi_hop_process_join_uncertainty_reason import (
    MultiHopProcessJoinUncertaintyReason,
)


def multi_hop_process_join_uncertainty_contract_error(
    uncertainty: MultiHopProcessJoinUncertainty,
) -> str | None:
    """Validate MultiHopProcessJoinUncertainty invariants."""

    if not isinstance(uncertainty, MultiHopProcessJoinUncertainty):
        return (
            f"Expected MultiHopProcessJoinUncertainty, got "
            f"{type(uncertainty).__name__}."
        )
    if (
        not isinstance(uncertainty.uncertainty_id, str)
        or len(uncertainty.uncertainty_id) != 64
    ):
        return (
            "MultiHopProcessJoinUncertainty.uncertainty_id must be a "
            "64-character SHA-256 hex string."
        )
    if (
        not isinstance(uncertainty.multi_hop_flow_id, str)
        or not uncertainty.multi_hop_flow_id
    ):
        return (
            "MultiHopProcessJoinUncertainty.multi_hop_flow_id must be a "
            "non-empty string."
        )
    if not isinstance(uncertainty.reason, MultiHopProcessJoinUncertaintyReason):
        return (
            "MultiHopProcessJoinUncertainty.reason must be a "
            "MultiHopProcessJoinUncertaintyReason member."
        )
    if (
        not isinstance(uncertainty.sink_module_id, str)
        or not uncertainty.sink_module_id
    ):
        return (
            "MultiHopProcessJoinUncertainty.sink_module_id must be a non-empty string."
        )
    if (
        not isinstance(uncertainty.sink_definition_id, str)
        or not uncertainty.sink_definition_id
    ):
        return (
            "MultiHopProcessJoinUncertainty.sink_definition_id must be a "
            "non-empty string."
        )
    if not isinstance(uncertainty.sink_span, SourceSpan):
        return "MultiHopProcessJoinUncertainty.sink_span must be a SourceSpan."

    expected_id = multi_hop_process_join_uncertainty_id(
        uncertainty.multi_hop_flow_id,
        uncertainty.reason,
        uncertainty.sink_module_id,
        uncertainty.sink_definition_id,
        uncertainty.sink_span,
    )
    if uncertainty.uncertainty_id != expected_id:
        return (
            f"MultiHopProcessJoinUncertainty.uncertainty_id digest mismatch: "
            f"expected '{expected_id}', got '{uncertainty.uncertainty_id}'."
        )

    return None
