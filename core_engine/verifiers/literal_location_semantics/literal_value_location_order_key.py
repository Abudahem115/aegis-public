"""Deterministic sort key for LiteralValueLocation."""

from .literal_value_location import LiteralValueLocation


def literal_value_location_order_key(
    loc: LiteralValueLocation,
) -> tuple[int, int, str, str, str, str]:
    """Sort key based on span, kind, access kind, base name, and location ID."""

    return (
        loc.span.start_byte,
        loc.span.end_byte,
        loc.kind.value,
        loc.access_kind.value,
        loc.base_name,
        loc.location_id,
    )
