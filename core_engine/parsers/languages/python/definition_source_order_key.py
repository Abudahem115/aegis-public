"""Deterministic source-order key for normalized definitions."""

from ...ir import Definition


def definition_source_order_key(definition: Definition) -> tuple[int, int, str]:
    """Sort definitions by byte range and opaque identifier."""

    return (
        definition.span.start_byte,
        definition.span.end_byte,
        definition.definition_id,
    )
