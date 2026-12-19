"""Version manifest for process-execution semantics."""

PROCESS_EXECUTION_CONTEXT_SCHEMA_VERSION = "0.1.0"
PROCESS_EXECUTION_SCHEMA_VERSION = "0.1.0"
PROCESS_INVOCATION_SCHEMA_VERSION = "0.1.0"

PROCESS_EXECUTION_LIMITATIONS = (
    "canonical_subprocess_module_identity_only",
    "function_local_input_taint_only",
    "literal_sequence_container_only",
    "no_cwe_mapping_or_security_verdict",
    "target_program_semantics_not_modeled",
    "target_platform_must_be_caller_selected",
)
