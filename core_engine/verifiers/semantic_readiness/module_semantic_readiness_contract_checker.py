"""Contract error checker for ModuleSemanticReadiness."""

from ...parsers import LanguageId
from .constants import SEMANTIC_READINESS_SCHEMA_VERSION
from .function_semantic_readiness_contract_error import (
    function_semantic_readiness_contract_error,
)
from .function_semantic_readiness_order_key import (
    function_semantic_readiness_order_key,
)
from .limits import MAX_READINESS_FUNCTIONS_PER_MODULE
from .module_semantic_readiness import ModuleSemanticReadiness
from .module_semantic_readiness_id import module_semantic_readiness_id
from .semantic_readiness_completeness import SemanticReadinessCompleteness


def module_semantic_readiness_contract_checker(
    module_readiness: ModuleSemanticReadiness,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleSemanticReadiness satisfies global structural invariants."""

    if (
        not isinstance(module_readiness.schema_version, str)
        or module_readiness.schema_version != SEMANTIC_READINESS_SCHEMA_VERSION
    ):
        return f"ModuleSemanticReadiness.schema_version must be '{SEMANTIC_READINESS_SCHEMA_VERSION}'."
    if (
        not isinstance(module_readiness.result_id, str)
        or len(module_readiness.result_id) != 64
    ):
        return "ModuleSemanticReadiness.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(module_readiness.language_id, LanguageId)
        or module_readiness.language_id is not expected_language_id
    ):
        return f"ModuleSemanticReadiness.language_id must match expected language '{expected_language_id.value}'."
    if (
        not isinstance(module_readiness.module_id, str)
        or module_readiness.module_id != expected_module_id
    ):
        return f"ModuleSemanticReadiness.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(module_readiness.source_sha256, str)
        or module_readiness.source_sha256 != expected_source_sha256
    ):
        return f"ModuleSemanticReadiness.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(module_readiness.completeness, SemanticReadinessCompleteness):
        return "ModuleSemanticReadiness.completeness must be a SemanticReadinessCompleteness member."
    if not isinstance(module_readiness.functions, tuple):
        return "ModuleSemanticReadiness.functions must be a tuple."
    if len(module_readiness.functions) > MAX_READINESS_FUNCTIONS_PER_MODULE:
        return (
            f"ModuleSemanticReadiness has {len(module_readiness.functions)} functions, "
            f"exceeding limit {MAX_READINESS_FUNCTIONS_PER_MODULE}."
        )

    for fn in module_readiness.functions:
        err = function_semantic_readiness_contract_error(
            fn,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err

    sorted_functions = tuple(
        sorted(
            module_readiness.functions,
            key=function_semantic_readiness_order_key,
        )
    )
    if module_readiness.functions != sorted_functions:
        return "ModuleSemanticReadiness.functions must be canonically ordered."

    expected_result_id = module_semantic_readiness_id(
        module_readiness.schema_version,
        module_readiness.language_id,
        module_readiness.module_id,
        module_readiness.source_sha256,
        module_readiness.functions,
        module_readiness.completeness,
        module_readiness.component_versions,
        module_readiness.resource_policy_sha256,
    )
    if module_readiness.result_id != expected_result_id:
        return (
            f"ModuleSemanticReadiness.result_id digest mismatch: "
            f"expected '{expected_result_id}', got '{module_readiness.result_id}'."
        )

    return None
