"""Explicit ordering for reaching-definition relations."""

from .reaching_definition import ReachingDefinition


def reaching_definition_order_key(value: ReachingDefinition) -> tuple[str, str]:
    """Order relations without depending on internal set iteration."""

    return value.use_id, value.definition_id
