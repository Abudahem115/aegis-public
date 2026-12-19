"""Contract error wrapper for ModuleExceptionSemantics."""

from ...parsers import LanguageId
from .module_exception_semantics import ModuleExceptionSemantics
from .module_exception_semantics_contract_checker import (
    module_exception_semantics_contract_checker,
)


def module_exception_semantics_contract_error(
    module_semantics: ModuleExceptionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Return contract error string if invalid, else None."""

    return module_exception_semantics_contract_checker(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
