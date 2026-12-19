"""Validator function raising VerifierContractError if ModuleSemanticReadiness fails invariants."""

from ...exceptions import VerifierContractError
from ...parsers import LanguageId
from .module_semantic_readiness import ModuleSemanticReadiness
from .module_semantic_readiness_contract_error import (
    module_semantic_readiness_contract_error,
)


def validate_module_semantic_readiness(
    module_readiness: ModuleSemanticReadiness,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> None:
    """Raise VerifierContractError if ModuleSemanticReadiness violates its invariants."""

    err = module_semantic_readiness_contract_error(
        module_readiness,
        expected_module_id,
        expected_source_sha256,
        expected_language_id,
    )
    if err is not None:
        raise VerifierContractError(
            "ModuleSemanticReadiness failed contract validation.",
            err,
        )
