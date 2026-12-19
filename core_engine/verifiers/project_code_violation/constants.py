"""Versioned development policy and bounded conditional claim contract."""

from .code_violation_policy import CodeViolationPolicy

PROJECT_CODE_VERIFICATION_SCHEMA = "aegis.project-code-verification/0.1.0"
PROJECT_CODE_VIOLATION_SCHEMA = "aegis.project-code-violation/0.1.0"
PROJECT_CODE_VIOLATION_PROFILE = "python.forward-call-syntax-prohibition/0.1.0"
PROJECT_CODE_VIOLATION_POLICY = CodeViolationPolicy(
    "aegis.dev.python.external-call-syntax",
    "0.1.0",
    "CWE-94",
    "Externally controlled call syntax supplied to builtin eval/exec operand zero is disallowed.",
    True,
)
PROJECT_CODE_VIOLATION_ASSUMPTIONS = (
    "source_function_is_invoked_and_modeled_prefix_executes_normally",
    "pinned_input_source_is_externally_controlled_under_requested_taint_policy",
    "source_string_identity_is_preserved_across_recorded_forward_bindings",
    "lexical_builtin_identity_model_and_upstream_runtime_assumptions_hold",
    "one_positional_eval_exec_operand_uses_default_namespace_context",
    "development_policy_disallows_external_call_syntax_independently_of_intent",
)
PROJECT_CODE_VIOLATION_LIMITATIONS = (
    "experimental_conditional_policy_findings_not_released_cwe_coverage",
    "harmless_syntax_witness_not_executed_not_malicious_effect_or_exploit_proof",
    "all_upstream_partiality_identity_context_and_prefix_limits_remain",
    "positive_literal_restrictions_and_unsupported_domains_remain_unknown",
    "unsat_excludes_only_recorded_trace_empty_result_does_not_mean_safe",
    "exhaustive_over_upstream_assessments_not_all_project_behaviors",
    "solver_limits_apply_per_constraint_not_whole_project",
    "source_replay_proves_consistency_not_historical_solver_authenticity",
    "no_patch_security_function_or_integration_acceptance",
)
