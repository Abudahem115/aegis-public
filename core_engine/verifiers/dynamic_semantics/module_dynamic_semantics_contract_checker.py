"""Contract error checker for ModuleDynamicSemantics."""

from ...parsers import LanguageId
from .constants import DYNAMIC_SEMANTICS_SCHEMA_VERSION
from .dynamic_boundary_completeness import DynamicBoundaryCompleteness
from .function_dynamic_semantics_contract_error import (
    function_dynamic_semantics_contract_error,
)
from .function_dynamic_semantics_order_key import (
    function_dynamic_semantics_order_key,
)
from .limits import (
    MAX_DYNAMIC_BOUNDARIES_PER_MODULE,
    MAX_DYNAMIC_FUNCTIONS_PER_MODULE,
)
from .module_dynamic_semantics import ModuleDynamicSemantics
from .module_dynamic_semantics_id import module_dynamic_semantics_id


def module_dynamic_semantics_contract_checker(
    module_semantics: ModuleDynamicSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleDynamicSemantics satisfies global structural invariants."""

    if (
        not isinstance(module_semantics.schema_version, str)
        or module_semantics.schema_version != DYNAMIC_SEMANTICS_SCHEMA_VERSION
    ):
        return f"ModuleDynamicSemantics.schema_version must be '{DYNAMIC_SEMANTICS_SCHEMA_VERSION}'."
    if (
        not isinstance(module_semantics.result_id, str)
        or len(module_semantics.result_id) != 64
    ):
        return "ModuleDynamicSemantics.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(module_semantics.language_id, LanguageId)
        or module_semantics.language_id is not expected_language_id
    ):
        return f"ModuleDynamicSemantics.language_id must match expected language '{expected_language_id.value}'."
    if (
        not isinstance(module_semantics.module_id, str)
        or module_semantics.module_id != expected_module_id
    ):
        return f"ModuleDynamicSemantics.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(module_semantics.source_sha256, str)
        or module_semantics.source_sha256 != expected_source_sha256
    ):
        return f"ModuleDynamicSemantics.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(module_semantics.completeness, DynamicBoundaryCompleteness):
        return "ModuleDynamicSemantics.completeness must be a DynamicBoundaryCompleteness member."
    if not isinstance(module_semantics.functions, tuple):
        return "ModuleDynamicSemantics.functions must be a tuple."
    if len(module_semantics.functions) > MAX_DYNAMIC_FUNCTIONS_PER_MODULE:
        return (
            f"ModuleDynamicSemantics has {len(module_semantics.functions)} functions, "
            f"exceeding limit {MAX_DYNAMIC_FUNCTIONS_PER_MODULE}."
        )

    total_boundaries = sum(len(f.boundaries) for f in module_semantics.functions)
    if total_boundaries > MAX_DYNAMIC_BOUNDARIES_PER_MODULE:
        return (
            f"ModuleDynamicSemantics has {total_boundaries} total boundaries, "
            f"exceeding limit {MAX_DYNAMIC_BOUNDARIES_PER_MODULE}."
        )

    for fn in module_semantics.functions:
        err = function_dynamic_semantics_contract_error(
            fn,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err

    sorted_functions = tuple(
        sorted(
            module_semantics.functions,
            key=function_dynamic_semantics_order_key,
        )
    )
    if module_semantics.functions != sorted_functions:
        return "ModuleDynamicSemantics.functions must be canonically ordered."

    expected_result_id = module_dynamic_semantics_id(
        module_semantics.schema_version,
        module_semantics.language_id,
        module_semantics.module_id,
        module_semantics.source_sha256,
        module_semantics.functions,
        module_semantics.completeness,
        module_semantics.resource_policy_sha256,
    )
    if module_semantics.result_id != expected_result_id:
        return (
            f"ModuleDynamicSemantics.result_id digest mismatch: "
            f"expected '{expected_result_id}', got '{module_semantics.result_id}'."
        )

    return None
