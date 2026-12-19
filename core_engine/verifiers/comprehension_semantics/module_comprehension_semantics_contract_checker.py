"""Contract error checker for ModuleComprehensionSemantics."""

from ...parsers import LanguageId
from .comprehension_completeness import ComprehensionCompleteness
from .constants import COMPREHENSION_SEMANTICS_SCHEMA_VERSION
from .function_comprehension_semantics_contract_error import (
    function_comprehension_semantics_contract_error,
)
from .function_comprehension_semantics_order_key import (
    function_comprehension_semantics_order_key,
)
from .limits import (
    MAX_COMPREHENSION_FUNCTIONS_PER_MODULE,
    MAX_COMPREHENSIONS_PER_MODULE,
)
from .module_comprehension_semantics import ModuleComprehensionSemantics
from .module_comprehension_semantics_id import module_comprehension_semantics_id


def module_comprehension_semantics_contract_checker(
    module_semantics: ModuleComprehensionSemantics,
    expected_module_id: str,
    expected_source_sha256: str,
    expected_language_id: LanguageId,
) -> str | None:
    """Validate that ModuleComprehensionSemantics satisfies global structural invariants."""

    if (
        not isinstance(module_semantics.schema_version, str)
        or module_semantics.schema_version != COMPREHENSION_SEMANTICS_SCHEMA_VERSION
    ):
        return f"ModuleComprehensionSemantics.schema_version must be '{COMPREHENSION_SEMANTICS_SCHEMA_VERSION}'."
    if (
        not isinstance(module_semantics.result_id, str)
        or len(module_semantics.result_id) != 64
    ):
        return "ModuleComprehensionSemantics.result_id must be a 64-character SHA-256 hex string."
    if (
        not isinstance(module_semantics.language_id, LanguageId)
        or module_semantics.language_id is not expected_language_id
    ):
        return f"ModuleComprehensionSemantics.language_id must match expected language '{expected_language_id.value}'."
    if (
        not isinstance(module_semantics.module_id, str)
        or module_semantics.module_id != expected_module_id
    ):
        return f"ModuleComprehensionSemantics.module_id must match expected module '{expected_module_id}'."
    if (
        not isinstance(module_semantics.source_sha256, str)
        or module_semantics.source_sha256 != expected_source_sha256
    ):
        return f"ModuleComprehensionSemantics.source_sha256 must match expected SHA-256 '{expected_source_sha256}'."
    if not isinstance(module_semantics.completeness, ComprehensionCompleteness):
        return "ModuleComprehensionSemantics.completeness must be a ComprehensionCompleteness member."
    if not isinstance(module_semantics.functions, tuple):
        return "ModuleComprehensionSemantics.functions must be a tuple."
    if len(module_semantics.functions) > MAX_COMPREHENSION_FUNCTIONS_PER_MODULE:
        return (
            f"ModuleComprehensionSemantics has {len(module_semantics.functions)} functions, "
            f"exceeding limit {MAX_COMPREHENSION_FUNCTIONS_PER_MODULE}."
        )

    total_facts = sum(len(f.facts) for f in module_semantics.functions)
    if total_facts > MAX_COMPREHENSIONS_PER_MODULE:
        return (
            f"ModuleComprehensionSemantics has {total_facts} total facts, "
            f"exceeding limit {MAX_COMPREHENSIONS_PER_MODULE}."
        )

    for fn in module_semantics.functions:
        err = function_comprehension_semantics_contract_error(
            fn,
            expected_module_id,
            expected_source_sha256,
        )
        if err is not None:
            return err

    sorted_functions = tuple(
        sorted(
            module_semantics.functions,
            key=function_comprehension_semantics_order_key,
        )
    )
    if module_semantics.functions != sorted_functions:
        return "ModuleComprehensionSemantics.functions must be canonically ordered."

    expected_result_id = module_comprehension_semantics_id(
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
            f"ModuleComprehensionSemantics.result_id digest mismatch: "
            f"expected '{expected_result_id}', got '{module_semantics.result_id}'."
        )

    return None
