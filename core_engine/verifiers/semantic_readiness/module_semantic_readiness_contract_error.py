"""Contract error helper for ModuleSemanticReadiness."""

from ...parsers import LanguageId
from .module_semantic_readiness import ModuleSemanticReadiness
from .module_semantic_readiness_contract_checker import (
    module_semantic_readiness_contract_checker,
)


def module_semantic_readiness_contract_error(
    module_readiness: ModuleSemanticReadiness,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleSemanticReadiness obeys all structural and contract rules."""

    if not isinstance(module_readiness, ModuleSemanticReadiness):
        return "Object is not an instance of ModuleSemanticReadiness."

    return module_semantic_readiness_contract_checker(
        module_readiness,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
