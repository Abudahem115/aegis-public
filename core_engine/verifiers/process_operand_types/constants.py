"""Bounded development text-type evidence, not process or security clearance."""

PROCESS_OPERAND_TYPES_SCHEMA = "aegis.process-operand-types/0.1.0"
PROCESS_OPERAND_TYPES_PROFILE = "python.local-reaching-text-definitions/0.1.0"
MAX_OPERAND_TYPE_CALLS = 256
MAX_OPERAND_TYPE_STEPS = 256
MAX_OPERAND_TYPE_DEPTH = 32
MAX_OPERAND_TYPE_MODULE_BYTES = 1_000_000
PROCESS_OPERAND_TYPES_ASSUMPTIONS = (
    "conditional_on_normal_evaluation_of_the_selected_call_operand",
    "lexical_builtin_import_identity_and_unmodified_python_runtime",
    "all_reaching_definitions_must_establish_plain_string_values",
)
PROCESS_OPERAND_TYPES_LIMITATIONS = (
    "type_evidence_only_not_taint_neutralization_or_command_safety",
    "canonical_subprocess_calls_in_function_bodies_only",
    "parameters_returns_containers_conversions_and_general_calls_remain_unknown",
    "unsupported_dataflow_or_cyclic_definitions_remain_unknown",
    "does_not_resolve_platform_shell_executable_or_project_coverage",
    "no_solver_finding_negative_verdict_or_patch_acceptance",
)
