"""Explicit ordering for local definition facts."""

from .variable_definition import VariableDefinition


def variable_definition_order_key(
    value: VariableDefinition,
) -> tuple[int, int, str, str, str]:
    """Order definitions by source, identity, and semantic kind."""

    return (
        value.span.start_byte,
        value.span.end_byte,
        value.name,
        value.kind.value,
        value.definition_id,
    )
