"""Contract error helper for ModuleDynamicSemantics."""

from ...parsers import LanguageId
from .module_dynamic_semantics import ModuleDynamicSemantics
from .module_dynamic_semantics_contract_checker import (
    module_dynamic_semantics_contract_checker,
)


def module_dynamic_semantics_contract_error(
    module_semantics: ModuleDynamicSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleDynamicSemantics obeys all structural and contract rules."""

    if not isinstance(module_semantics, ModuleDynamicSemantics):
        return "Object is not an instance of ModuleDynamicSemantics."

    return module_dynamic_semantics_contract_checker(
        module_semantics,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
