"""Contract error helper for ModuleComprehensionSemantics."""

from ...parsers import LanguageId
from .module_comprehension_semantics import ModuleComprehensionSemantics
from .module_comprehension_semantics_contract_checker import (
    module_comprehension_semantics_contract_checker,
)


def module_comprehension_semantics_contract_error(
    module_semantics: ModuleComprehensionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleComprehensionSemantics obeys all structural and contract rules."""

    if not isinstance(module_semantics, ModuleComprehensionSemantics):
        return "Object is not an instance of ModuleComprehensionSemantics."

    return module_comprehension_semantics_contract_checker(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
