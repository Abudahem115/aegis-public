"""Structural validation for a module taint value at later boundaries."""

import re

from ...parsers import LanguageId
from .constants import TAINT_SCHEMA_VERSION
from .function_taint import FunctionTaint
from .function_taint_order_key import function_taint_order_key
from .function_taint_structure_contract_error import (
    function_taint_structure_contract_error,
)
from .limits import MAX_FUNCTIONS_PER_TAINT_MODULE, MAX_TAINT_FACTS_PER_MODULE
from .module_taint import ModuleTaint
from .taint_policy import TaintPolicy
from .taint_policy_contract_error import taint_policy_contract_error
from .taint_policy_sha256 import taint_policy_sha256
from .taint_scope_coverage import TaintScopeCoverage


def module_taint_structure_contract_error(
    result: object,
    policy: object,
) -> str | None:
    """Return the first malformed self-contained module taint property."""

    if not isinstance(result, ModuleTaint):
        return f"Expected ModuleTaint, got {type(result).__name__}."
    if not isinstance(policy, TaintPolicy):
        return f"Expected TaintPolicy, got {type(policy).__name__}."
    policy_error = taint_policy_contract_error(policy)
    if policy_error is not None:
        return f"Supplied TaintPolicy is invalid: {policy_error}"
    if (
        result.taint_schema_version != TAINT_SCHEMA_VERSION
        or not isinstance(result.data_flow_schema_version, str)
        or not result.data_flow_schema_version
        or "\x00" in result.data_flow_schema_version
        or not isinstance(result.cfg_schema_version, str)
        or not result.cfg_schema_version
        or "\x00" in result.cfg_schema_version
    ):
        return "Module taint schema identity is malformed."
    if (
        not isinstance(result.module_id, str)
        or not result.module_id
        or "\x00" in result.module_id
        or not isinstance(result.path, str)
        or not result.path
        or "\x00" in result.path
        or not isinstance(result.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.source_sha256) is None
        or not isinstance(result.language_id, LanguageId)
    ):
        return "Module taint identity or source provenance is malformed."
    if any(
        not isinstance(value, str) or not value or "\x00" in value
        for value in (
            result.parser_name,
            result.parser_version,
            result.grammar_name,
            result.grammar_version,
        )
    ) or (
        isinstance(result.grammar_abi_version, bool)
        or not isinstance(result.grammar_abi_version, int)
        or result.grammar_abi_version < 0
    ):
        return "Module taint parser or grammar provenance is malformed."
    if (
        result.policy_id != policy.policy_id
        or result.policy_version != policy.policy_version
        or not isinstance(result.policy_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", result.policy_sha256) is None
        or result.policy_sha256 != taint_policy_sha256(policy)
        or result.scope_coverage
        not in {
            TaintScopeCoverage.FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS,
            TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS,
        }
    ):
        return "Module taint policy identity, digest, or coverage is malformed."
    if (
        not isinstance(result.functions, tuple)
        or len(result.functions) > MAX_FUNCTIONS_PER_TAINT_MODULE
        or any(not isinstance(value, FunctionTaint) for value in result.functions)
    ):
        return "Module taint functions must be a tuple of contract values."
    aggregate_facts = 0
    for value in result.functions:
        error = function_taint_structure_contract_error(value, result, policy)
        if error is not None:
            return error
        aggregate_facts += len(value.flows) + len(value.unsupported)
        if aggregate_facts > MAX_TAINT_FACTS_PER_MODULE:
            return "Module taint aggregate fact budget is exceeded."
    if result.functions != tuple(
        sorted(result.functions, key=function_taint_order_key)
    ):
        return "Module taint functions must be explicitly ordered."
    definition_ids = tuple(value.definition_id for value in result.functions)
    if len(definition_ids) != len(set(definition_ids)):
        return "Module taint function identities must be unique."
    return None
