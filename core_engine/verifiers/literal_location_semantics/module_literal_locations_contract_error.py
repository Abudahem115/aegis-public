"""Contract error helper for ModuleLiteralLocations."""

from ...parsers import LanguageId
from .module_literal_locations import ModuleLiteralLocations
from .module_literal_locations_contract_checker import (
    module_literal_locations_contract_checker,
)


def module_literal_locations_contract_error(
    module_locations: ModuleLiteralLocations,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleLiteralLocations obeys all structural and contract rules."""

    if not isinstance(module_locations, ModuleLiteralLocations):
        return "Object is not an instance of ModuleLiteralLocations."

    return module_literal_locations_contract_checker(
        module_locations,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
