"""Constants for bounded multi-hop interprocedural analysis."""

MULTI_HOP_SCHEMA_VERSION = "0.1.0"

MULTI_HOP_LIMITATIONS = (
    "Interprocedural analysis is bounded to a maximum depth of 3 hops.",
    "Direct and mutual recursion are detected and recorded with explicit uncertainty.",
    "Cycle detection inspects the active call chain to prevent infinite worklist expansion.",
    "Semantic readiness uncertainty reasons from upstream layers are strictly preserved across hops.",
    "Module-level source propagation is intentionally bounded to straight-line "
    "assignments and aliases; branch-dependent source bindings are fail-closed "
    "with MODULE_LEVEL_SOURCE_AMBIGUITY.",
    "A source bound inside a function seeds a callee only through the caller's "
    "complete reaching definitions; a caller with partial Data Flow seeds "
    "nothing and is recorded as FUNCTION_LOCAL_SOURCE_DATA_FLOW_PARTIAL.",
)
