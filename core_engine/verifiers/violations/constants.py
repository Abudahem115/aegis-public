"""Versioned identities for candidate-local violation constraints."""

CANDIDATE_VIOLATION_CONSTRAINT_SCHEMA_VERSION = "0.1.0"
CANDIDATE_VIOLATION_ENCODING_PROFILE = "aegis.candidate-path-neutralization.v1"
CANDIDATE_VIOLATION_LIMITATIONS = (
    "single_candidate_single_rule",
    "path_and_context_bound_neutralization_only",
    "upstream_unknown_is_not_collapsed",
    "no_finding_or_security_verdict",
)
