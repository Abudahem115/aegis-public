"""Validator function raising VerifierContractError if ModuleLiteralLocations fails invariants."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from .module_literal_locations import ModuleLiteralLocations
from .module_literal_locations_contract_error import (
    module_literal_locations_contract_error,
)


def validate_module_literal_locations(
    module_locations: ModuleLiteralLocations,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> None:
    """Raise VerifierContractError if ModuleLiteralLocations violates its invariants."""

    err = module_literal_locations_contract_error(
        module_locations,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
    if err is not None:
        raise VerifierContractError(
            "ModuleLiteralLocations failed contract validation.",
            err,
        )
