"""Strict contract validator for ModuleExceptionSemantics."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from .module_exception_semantics import ModuleExceptionSemantics
from .module_exception_semantics_contract_checker import (
    module_exception_semantics_contract_checker,
)


def validate_module_exception_semantics(
    module_semantics: ModuleExceptionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> None:
    """Raise VerifierContractError if ModuleExceptionSemantics violates invariants."""

    err = module_exception_semantics_contract_checker(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
    if err is not None:
        raise VerifierContractError(err)
