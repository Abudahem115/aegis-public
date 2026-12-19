"""Detect definition ordering lost inside one coarse CFG node."""

from ...data_flow import UnsupportedDataFlow, VariableDefinition
from ...data_flow.unsupported_data_flow_order_key import (
    unsupported_data_flow_order_key,
)


def python_same_node_definition_uncertainties(
    definitions: tuple[VariableDefinition, ...],
) -> tuple[UnsupportedDataFlow, ...]:
    """Mark repeated same-name writes in one CFG node as explicitly partial."""

    counts: dict[tuple[str, str], int] = {}
    for value in definitions:
        key = value.cfg_node_id, value.name
        counts[key] = counts.get(key, 0) + 1
    uncertainties = tuple(
        UnsupportedDataFlow(
            "same_node_redefinition",
            value.span,
            "Ordering of repeated same-name definitions in one CFG node is deferred.",
        )
        for value in definitions
        if counts[(value.cfg_node_id, value.name)] > 1
    )
    return tuple(sorted(set(uncertainties), key=unsupported_data_flow_order_key))
