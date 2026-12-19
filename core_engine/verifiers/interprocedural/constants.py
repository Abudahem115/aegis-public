"""Version and reviewed scope of the first interprocedural slice."""

INTERPROCEDURAL_SCHEMA_VERSION = "0.1.0"

# Sentinel definition_id for a call/return site whose caller is module-level
# code, not any function definition. The linker reports this as a real,
# meaningful None (CallGraphEdge.caller_definition_id is str | None); this
# is the one shared substitution wherever a downstream contract requires a
# plain non-empty str.
MODULE_SCOPE_DEFINITION_ID = "<module>"

INTERPROCEDURAL_LIMITATIONS = (
    "argument_to_parameter_only",
    "no_return_or_cycle_propagation",
    "no_security_semantics",
    "resolved_runtime_call_edges_only",
    "unsupported_language_features_are_call_scoped",
)
