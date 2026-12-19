"""Versioned constants for interprocedural context-bound neutralization analysis."""

INTERPROCEDURAL_NEUTRALIZATION_SCHEMA_VERSION = "0.1.0"
INTERPROCEDURAL_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-78.interprocedural-shell.neutralization"
)
INTERPROCEDURAL_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
INTERPROCEDURAL_NEUTRALIZATION_LIMITATIONS = (
    "terminal_function_only",
    "parameter_seed_or_direct_single_reaching_return_seed_only",
    "no_local_source_call_recognition",
    "function_local_assignment_expression_slice_only",
    "posix_shell_special_element_neutralization_only",
    "argument_injection_not_proven_absent",
    "no_finding_or_security_verdict",
)
