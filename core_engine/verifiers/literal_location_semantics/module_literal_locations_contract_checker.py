"""Contract error checker for ModuleLiteralLocations."""

from ...parsers import LanguageId
from .constants import LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION
from .function_literal_locations_contract_error import (
    function_literal_locations_contract_error,
)
from .function_literal_locations_order_key import (
    function_literal_locations_order_key,
)
from .limits import (
    MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE,
    MAX_LITERAL_LOCATIONS_PER_MODULE,
)
from .literal_location_completeness import LiteralLocationCompleteness
from .module_literal_locations import ModuleLiteralLocations
from .module_literal_locations_id import module_literal_locations_id


def module_literal_locations_contract_checker(
    module_locations: ModuleLiteralLocations,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleLiteralLocations satisfies global structural invariants."""

    if (
        not isinstance(module_locations.schema_version, str)
        or module_locations.schema_version != LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION
    ):
        return f"ModuleLiteralLocations.schema_version must be '{LITERAL_LOCATION_SEMANTICS_SCHEMA_VERSION}'."
    if (
        not isinstance(module_locations.result_id, str)
        or len(module_locations.result_id) != 64
    ):
        return "ModuleLiteralLocations.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(module_locations.language_id, LanguageId)
        or module_locations.language_id is not expected_language_id
    ):
        return f"ModuleLiteralLocations.language_id must match expected language '{expected_language_id.value}'."
    if (
        not isinstance(module_locations.module_id, str)
        or module_locations.module_id != expected_module_id
    ):
        return f"ModuleLiteralLocations.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(module_locations.source_sha256, str)
        or module_locations.source_sha256 != expected_source_sha256
    ):
        return f"ModuleLiteralLocations.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(module_locations.completeness, LiteralLocationCompleteness):
        return "ModuleLiteralLocations.completeness must be a LiteralLocationCompleteness member."
    if not isinstance(module_locations.functions, tuple):
        return "ModuleLiteralLocations.functions must be a tuple."
    if len(module_locations.functions) > MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE:
        return (
            f"ModuleLiteralLocations has {len(module_locations.functions)} functions, "
            f"exceeding limit {MAX_LITERAL_LOCATION_FUNCTIONS_PER_MODULE}."
        )

    total_locations = sum(len(f.locations) for f in module_locations.functions)
    if total_locations > MAX_LITERAL_LOCATIONS_PER_MODULE:
        return (
            f"ModuleLiteralLocations has {total_locations} total locations, "
            f"exceeding limit {MAX_LITERAL_LOCATIONS_PER_MODULE}."
        )

    for fn in module_locations.functions:
        err = function_literal_locations_contract_error(
            fn,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err

    sorted_functions = tuple(
        sorted(
            module_locations.functions,
            key=function_literal_locations_order_key,
        )
    )
    if module_locations.functions != sorted_functions:
        return "ModuleLiteralLocations.functions must be canonically ordered."

    expected_result_id = module_literal_locations_id(
        module_locations.schema_version,
        module_locations.language_id,
        module_locations.module_id,
        module_locations.source_sha256,
        module_locations.functions,
        module_locations.completeness,
        module_locations.resource_policy_sha256,
    )
    if module_locations.result_id != expected_result_id:
        return (
            f"ModuleLiteralLocations.result_id digest mismatch: "
            f"expected '{expected_result_id}', got '{module_locations.result_id}'."
        )

    return None
