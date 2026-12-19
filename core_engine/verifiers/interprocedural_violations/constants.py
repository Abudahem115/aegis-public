"""Versioned identities for interprocedural candidate-local violation constraints."""

INTERPROCEDURAL_VIOLATION_CONSTRAINT_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_VIOLATION_ENCODING_PROFILE = (
    "aegis.interprocedural-path-neutralization.v1"
)
INTERPROCEDURAL_VIOLATION_LIMITATIONS = (
    "single_candidate_single_rule",
    "terminal_function_path_feasibility_only",
    "call_chain_hop_conditions_not_encoded",
    "parameter_seed_neutralization_only",
    "upstream_unknown_is_not_collapsed",
    "no_finding_or_security_verdict",
)
