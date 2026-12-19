"""Deterministic sort key for FunctionLiteralLocations."""

from .function_literal_locations import FunctionLiteralLocations


def function_literal_locations_order_key(
    function_locations: FunctionLiteralLocations,
) -> str:
    """Sort key based on definition ID."""

    return function_locations.definition_id
