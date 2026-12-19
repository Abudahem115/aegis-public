"""Contract checker for ModuleExceptionSemantics."""

from ...parsers import LanguageId
from .constants import EXCEPTION_SEMANTICS_SCHEMA_VERSION
from .exception_boundary_completeness import ExceptionBoundaryCompleteness
from .function_exception_semantics_contract_error import (
    function_exception_semantics_contract_error,
)
from .function_exception_semantics_order_key import (
    function_exception_semantics_order_key,
)
from .module_exception_semantics import ModuleExceptionSemantics
from .module_exception_semantics_id import module_exception_semantics_id


def module_exception_semantics_contract_checker(
    module_semantics: ModuleExceptionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate ModuleExceptionSemantics structure, sorting, and cryptographic provenance."""

    if (
        not isinstance(module_semantics.schema_version, str)
        or module_semantics.schema_version != EXCEPTION_SEMANTICS_SCHEMA_VERSION
    ):
        return f"ModuleExceptionSemantics.schema_version must equal '{EXCEPTION_SEMANTICS_SCHEMA_VERSION}'."
    if (
        not isinstance(module_semantics.result_id, str)
        or len(module_semantics.result_id) != 64
    ):
        return "ModuleExceptionSemantics.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(module_semantics.language_id, LanguageId)
        or module_semantics.language_id is not expected_language_id
    ):
        return f"ModuleExceptionSemantics.language_id must match expected language '{expected_language_id}'."
    if (
        not isinstance(module_semantics.module_id, str)
        or module_semantics.module_id != expected_module_id
    ):
        return f"ModuleExceptionSemantics.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(module_semantics.source_sha256, str)
        or module_semantics.source_sha256 != expected_source_sha256
    ):
        return f"ModuleExceptionSemantics.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(module_semantics.completeness, ExceptionBoundaryCompleteness):
        return "ModuleExceptionSemantics.completeness must be an ExceptionBoundaryCompleteness member."
    if not isinstance(module_semantics.functions, tuple):
        return "ModuleExceptionSemantics.functions must be a tuple."
    if not isinstance(module_semantics.limitations, tuple):
        return "ModuleExceptionSemantics.limitations must be a tuple."
    if (
        not isinstance(module_semantics.resource_policy_sha256, str)
        or len(module_semantics.resource_policy_sha256) != 64
    ):
        return "ModuleExceptionSemantics.resource_policy_sha256 must be a 64-char SHA-256 hex string."

    sorted_functions = tuple(
        sorted(
            module_semantics.functions,
            key=function_exception_semantics_order_key,
        )
    )
    if module_semantics.functions != sorted_functions:
        return "ModuleExceptionSemantics.functions must be strictly sorted by definition_id."

    for f in module_semantics.functions:
        err = function_exception_semantics_contract_error(
            f,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err

    expected_id = module_exception_semantics_id(
        module_semantics.schema_version,
        module_semantics.language_id,
        module_semantics.module_id,
        module_semantics.source_sha256,
        module_semantics.functions,
        module_semantics.completeness,
        module_semantics.resource_policy_sha256,
    )
    if module_semantics.result_id != expected_id:
        return f"ModuleExceptionSemantics.result_id digest mismatch: expected '{expected_id}', got '{module_semantics.result_id}'."

    return None
