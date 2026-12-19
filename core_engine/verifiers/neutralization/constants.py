"""Versioned constants for context-bound neutralization analysis."""

COMMAND_EXECUTION_CONTEXT_SCHEMA_VERSION = "0.1.0"
CODE_EXECUTION_CONTEXT_SCHEMA_VERSION = "0.1.0"
SQL_EXECUTION_CONTEXT_SCHEMA_VERSION = "0.1.0"
FILESYSTEM_PATH_CONTEXT_SCHEMA_VERSION = "0.1.0"
RANDOMNESS_QUALITY_CONTEXT_SCHEMA_VERSION = "0.1.0"
HTML_OUTPUT_CONTEXT_SCHEMA_VERSION = "0.1.0"
IMPORT_SEARCH_PATH_CONTEXT_SCHEMA_VERSION = "0.1.0"
CREDENTIAL_MATERIAL_CONTEXT_SCHEMA_VERSION = "0.1.0"
RESOURCE_LIFETIME_CONTEXT_SCHEMA_VERSION = "0.1.0"
VARIABLE_BINDING_CONTEXT_SCHEMA_VERSION = "0.1.0"
SEQUENCE_BOUNDS_CONTEXT_SCHEMA_VERSION = "0.1.0"
NEUTRALIZATION_EVALUATION_SCHEMA_VERSION = "0.2.0"
PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE = "aegis.python.cwe-78.os-system.neutralization"
PYTHON_OS_SYSTEM_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_OS_SYSTEM_NEUTRALIZATION_LIMITATIONS = (
    "static_call_target_identity_abstraction",
    "single_reviewed_command_template_only",
    "runtime_executable_identity_not_proven",
    "function_local_assignment_expression_slice_only",
    "posix_shell_special_element_neutralization_only",
    "argument_injection_not_proven_absent",
    "no_finding_or_security_verdict",
)
PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE = "aegis.python.cwe-94.eval-exec.neutralization"
PYTHON_EVAL_EXEC_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_EVAL_EXEC_NEUTRALIZATION_LIMITATIONS = (
    "exact_unshadowed_builtin_target_identity_only",
    "input_source_call_only",
    "function_local_assignment_expression_slice_only",
    "eval_exec_argument_zero_only",
    "no_code_neutralizer_is_modeled",
    "dynamic_globals_and_locals_semantics_not_modeled",
    "runtime_builtins_namespace_mutation_not_modeled",
)
PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-89.cursor-execute.neutralization"
)
PYTHON_SQL_EXECUTE_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_SQL_EXECUTE_NEUTRALIZATION_LIMITATIONS = (
    "cursor_receiver_proven_from_a_cursor_call_only",
    "execute_argument_zero_only",
    "function_local_assignment_expression_slice_only",
    "no_sql_neutralizer_is_modeled",
    "parameter_binding_is_recognised_only_by_the_absence_of_taint",
    "driver_specific_paramstyle_not_modeled",
)
PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-22.file-open.neutralization"
)
PYTHON_FILE_OPEN_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_FILE_OPEN_NEUTRALIZATION_LIMITATIONS = (
    "file_path_argument_zero_only",
    "function_local_assignment_expression_slice_only",
    "no_path_neutralizer_is_modeled",
    "containment_after_resolution_is_not_proven",
    "rejection_guards_are_not_read_here",
)
PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-330.module-random-store.neutralization"
)
PYTHON_WEAK_RANDOM_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_WEAK_RANDOM_NEUTRALIZATION_LIMITATIONS = (
    "stored_value_argument_zero_only",
    "function_local_assignment_expression_slice_only",
    "no_randomness_neutralization_is_modeled",
    "generator_reseeding_is_not_modeled",
    "entropy_of_a_derived_value_is_not_estimated",
)
PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-79.response-return.neutralization"
)
PYTHON_HTML_RESPONSE_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_HTML_RESPONSE_NEUTRALIZATION_LIMITATIONS = (
    "returned_value_argument_zero_only",
    "function_local_assignment_expression_slice_only",
    "element_text_escaping_only",
    "attribute_and_script_contexts_are_not_modeled",
    "an_escape_helper_outside_the_reviewed_set_is_not_recognised",
)
PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-427.sys-path.neutralization"
)
PYTHON_IMPORT_PATH_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_IMPORT_PATH_NEUTRALIZATION_LIMITATIONS = (
    "sys_path_mutation_calls_only",
    "function_local_assignment_expression_slice_only",
    "no_search_path_neutralizer_is_modeled",
    "attribute_store_and_whole_list_rebinding_are_not_modeled",
    "environment_variable_search_paths_are_not_modeled",
)
PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-259.credential-argument.neutralization"
)
PYTHON_CREDENTIAL_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_CREDENTIAL_NEUTRALIZATION_LIMITATIONS = (
    "keyword_declared_credentials_only",
    "function_local_assignment_expression_slice_only",
    "no_credential_neutralizer_is_modeled",
    "obfuscation_and_encoding_are_not_protection",
    "positionally_supplied_credentials_are_not_modeled",
)
PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-125.reconstructed-list-index.neutralization"
)
PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_PROFILE_VERSION = "1.0.0"
PYTHON_SEQUENCE_INDEX_NEUTRALIZATION_LIMITATIONS = (
    "reconstructed_single_block_lists_only",
    "integer_literal_indices_only",
    "an_unbounded_or_loop_built_list_is_never_a_candidate",
    "nothing_is_modeled_as_neutralizing_an_out_of_range_index",
    "out_of_range_read_raises_rather_than_disclosing_memory_in_python",
)
PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-457.conditional-binding.neutralization"
)
PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_PROFILE_VERSION = "1.1.0"
PYTHON_UNINITIALIZED_READ_NEUTRALIZATION_LIMITATIONS = (
    "plain_local_names_only",
    "bound_on_every_path_of_the_modeled_control_flow_graph",
    "ordinary_exception_transfers_preserve_pre_assignment_bindings",
    "bounded_simple_unbound_paths_not_arbitrary_loop_summaries",
    "module_globals_and_class_attributes_are_not_locals_here",
    "unbound_read_raises_rather_than_disclosing_memory_in_python",
)
PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE = (
    "aegis.python.cwe-772.resource-binding.neutralization"
)
PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_PROFILE_VERSION = "1.1.0"
PYTHON_RESOURCE_RELEASE_NEUTRALIZATION_LIMITATIONS = (
    "plain_name_bindings_only",
    "release_anywhere_in_the_acquiring_function",
    "exception_paths_are_not_distinguished_from_the_happy_path",
    "ownership_transfer_by_argument_is_not_modeled",
    "a_returned_resource_is_out_of_scope",
    "a_context_manager_binding_is_never_a_candidate",
)
