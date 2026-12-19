"""Validator function raising VerifierContractError if ModuleComprehensionSemantics fails invariants."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from .module_comprehension_semantics import ModuleComprehensionSemantics
from .module_comprehension_semantics_contract_error import (
    module_comprehension_semantics_contract_error,
)


def validate_module_comprehension_semantics(
    module_semantics: ModuleComprehensionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> None:
    """Raise VerifierContractError if ModuleComprehensionSemantics violates its invariants."""

    err = module_comprehension_semantics_contract_error(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
    if err is not None:
        raise VerifierContractError(
            "ModuleComprehensionSemantics failed contract validation.",
            err,
        )
