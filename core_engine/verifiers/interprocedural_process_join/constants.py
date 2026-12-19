"""Version manifest and limitations for interprocedural process join."""

INTERPROCEDURAL_PROCESS_JOIN_SCHEMA_VERSION = "0.1.0"

INTERPROCEDURAL_PROCESS_JOIN_LIMITATIONS = (
    "exact_invocation_matching_only",
    "explicit_selected_bindings_only",
    "no_cwe_mapping_or_security_verdict",
    "one_call_boundary_hop_only",
    "one_explicit_process_execution_context_per_run",
    "precomputed_interprocedural_taint_and_process_execution_only",
)
