"""Validator function raising VerifierContractError if ModuleDynamicSemantics fails invariants."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from .module_dynamic_semantics import ModuleDynamicSemantics
from .module_dynamic_semantics_contract_error import (
    module_dynamic_semantics_contract_error,
)


def validate_module_dynamic_semantics(
    module_semantics: ModuleDynamicSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> None:
    """Raise VerifierContractError if ModuleDynamicSemantics violates its invariants."""

    err = module_dynamic_semantics_contract_error(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
    if err is not None:
        raise VerifierContractError(
            "ModuleDynamicSemantics failed contract validation.",
            err,
        )
