"""Explicit semantic boundary for the first taint slice."""

from enum import StrEnum


class TaintScopeCoverage(StrEnum):
    """Coverage deliberately excludes heap and inter-procedural effects."""

    FUNCTION_LOCAL_VALUES_STATIC_CALL_PATHS = "function_local_values_static_call_paths"
    FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS = (
        "function_local_dynamic_code_sink_prefix_paths"
    )
