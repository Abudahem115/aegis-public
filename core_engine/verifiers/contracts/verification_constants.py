"""Version and limitation identities for verification aggregation."""

RULE_EVALUATION_SCHEMA_VERSION = "0.1.0"
VERIFICATION_RESULT_SCHEMA_VERSION = "aegis.verification-result.v2"
VERIFICATION_AGGREGATION_BOUNDS_PROFILE_ID = (
    "aegis.verification-result.aggregation-bounds"
)
VERIFICATION_AGGREGATION_BOUNDS_PROFILE_VERSION = "1.0.0"
VERIFICATION_RESULT_LIMITATIONS = (
    "candidate_local_findings_only",
    "no_project_security_verdict",
    "no_runtime_exploitability_claim",
    "provided_rule_set_only",
    "unknown_solver_results_remain_unresolved",
)
