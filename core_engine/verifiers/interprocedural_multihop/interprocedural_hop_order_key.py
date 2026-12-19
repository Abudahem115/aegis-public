"""Deterministic sort key for InterproceduralHop."""

from .interprocedural_hop import InterproceduralHop


def interprocedural_hop_order_key(
    hop: InterproceduralHop,
) -> tuple[str, str, str, str, str, int, int]:
    """Sort key for InterproceduralHop."""

    return (
        hop.from_module_id,
        hop.from_definition_id,
        hop.to_module_id,
        hop.to_definition_id,
        hop.direction.value,
        hop.call_site_span.start_byte,
        hop.call_site_span.end_byte,
    )
