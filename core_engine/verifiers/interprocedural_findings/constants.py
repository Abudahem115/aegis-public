"""Versioned identities for interprocedural finding-witness and finding contracts."""

INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_CANDIDATE_VIOLATION_WITNESS_LIMITATIONS = (
    "boolean_path_ir_only",
    "canonical_first_satisfiable_path",
    "terminal_function_only",
    "not_a_runtime_execution_trace",
    "no_project_security_verdict",
)

INTERPROCEDURAL_FINDING_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_FINDING_ASSESSMENT_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_FINDING_EVIDENCE_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_FINDING_SCOPE_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_ID = (
    "aegis.interprocedural-finding.analysis-bounds"
)
INTERPROCEDURAL_FINDING_ANALYSIS_BOUNDS_PROFILE_VERSION = "1.0.0"
TERMINAL_SEED_KIND_PARAMETER = "parameter"
