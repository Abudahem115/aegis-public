"""Explicit development profile and hard bounds; frozen rules are unchanged."""

PROJECT_CODE_PATH_SCHEMA = "aegis.project-code-path/0.1.0"
PROJECT_CODE_PATH_PROFILE = "python.forward-source-ascii-guards-prefix/0.2.0"
MAX_PROJECT_PREFIX_PREDICATES = 64
MAX_PROJECT_PREFIX_SUBSTITUTIONS = 64
MAX_PROJECT_PREFIX_STATEMENTS = 1024
MAX_PROJECT_PREFIX_NESTING = 32
MAX_PROJECT_PREFIX_STRING_BYTES = 1024
MAX_PROJECT_PREFIX_MODULE_BYTES = 1_000_000
MAX_PROJECT_CODE_PATH_ASSESSMENTS = 256
PROJECT_CODE_PATH_LIMITATIONS = (
    "path_feasibility_only_not_rule_violation_or_security_verdict",
    "conditional_on_invocation_of_source_function",
    "normal_execution_prefix_no_exception_feasibility_proof",
    "input_string_domain_is_unconstrained_no_io_model",
    "forward_calls_only_no_return_flow_or_module_source",
    "ordinary_undecorated_synchronous_nongenerator_frames_only",
    "terminal_one_positional_operand_default_context_only",
    "one_source_string_aliases_ascii_literals_and_equality_guards_only",
    "entry_to_selected_call_prefix_only_not_all_project_paths",
    "upstream_identity_and_dynamic_code_limitations_remain",
    "sat_does_not_prove_an_exploitable_code_string",
    "unsat_excludes_only_this_source_bound_trace_not_the_project",
)
