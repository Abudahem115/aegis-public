"""Contract error checker for FunctionLiteralLocations."""

from .function_literal_locations import FunctionLiteralLocations
from .limits import MAX_LITERAL_LOCATIONS_PER_FUNCTION
from .literal_location_completeness import LiteralLocationCompleteness
from .literal_location_flow_contract_error import (
    literal_location_flow_contract_error,
)
from .literal_location_flow_order_key import literal_location_flow_order_key
from .literal_location_uncertainty_reason import LiteralLocationUncertaintyReason
from .literal_value_location_contract_error import (
    literal_value_location_contract_error,
)
from .literal_value_location_order_key import literal_value_location_order_key


def function_literal_locations_contract_error(
    function_locations: FunctionLiteralLocations,
    expected_module_id: str,
    expected_source_sha256: str,
) -> str | None:
    """Validate that FunctionLiteralLocations adheres to boundary and sort rules."""

    if (
        not isinstance(function_locations.definition_id, str)
        or not function_locations.definition_id
    ):
        return "FunctionLiteralLocations.definition_id must be a non-empty string."
    if not isinstance(function_locations.completeness, LiteralLocationCompleteness):
        return "FunctionLiteralLocations.completeness must be a LiteralLocationCompleteness member."
    if not isinstance(function_locations.locations, tuple):
        return "FunctionLiteralLocations.locations must be a tuple."
    if not isinstance(function_locations.flows, tuple):
        return "FunctionLiteralLocations.flows must be a tuple."

    if len(function_locations.locations) > MAX_LITERAL_LOCATIONS_PER_FUNCTION:
        return (
            f"FunctionLiteralLocations has {len(function_locations.locations)} locations, "
            f"exceeding the limit {MAX_LITERAL_LOCATIONS_PER_FUNCTION}."
        )

    loc_ids: set[str] = set()
    for loc in function_locations.locations:
        err = literal_value_location_contract_error(
            loc,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err
        if loc.definition_id != function_locations.definition_id:
            return (
                f"LiteralValueLocation definition_id '{loc.definition_id}' "
                f"does not match owning function '{function_locations.definition_id}'."
            )
        loc_ids.add(loc.location_id)

    sorted_locations = tuple(
        sorted(
            function_locations.locations,
            key=literal_value_location_order_key,
        )
    )
    if function_locations.locations != sorted_locations:
        return "FunctionLiteralLocations.locations must be canonically ordered."

    for flow in function_locations.flows:
        err = literal_location_flow_contract_error(
            flow,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err
        if flow.definition_id != function_locations.definition_id:
            return (
                f"LiteralLocationFlow definition_id '{flow.definition_id}' "
                f"does not match owning function '{function_locations.definition_id}'."
            )
        if flow.write_location_id not in loc_ids:
            return (
                f"LiteralLocationFlow write_location_id '{flow.write_location_id}' "
                f"not found in function locations."
            )
        if flow.read_location_id not in loc_ids:
            return (
                f"LiteralLocationFlow read_location_id '{flow.read_location_id}' "
                f"not found in function locations."
            )

    sorted_flows = tuple(
        sorted(
            function_locations.flows,
            key=literal_location_flow_order_key,
        )
    )
    if function_locations.flows != sorted_flows:
        return "FunctionLiteralLocations.flows must be canonically ordered."

    for reason in function_locations.uncertainty_reasons:
        if not isinstance(reason, LiteralLocationUncertaintyReason):
            return f"FunctionLiteralLocations contains invalid uncertainty reason: {reason!r}."

    return None
