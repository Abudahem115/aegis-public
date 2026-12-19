"""Deterministic sort key for LiteralLocationFlow."""

from .literal_location_flow import LiteralLocationFlow


def literal_location_flow_order_key(
    flow: LiteralLocationFlow,
) -> tuple[str, str, str, str]:
    """Sort key based on write ID, read ID, base name, and flow ID."""

    return (
        flow.write_location_id,
        flow.read_location_id,
        flow.base_name,
        flow.flow_id,
    )
