"""Bounded development semantics; never reuse a released violation profile."""

PROJECT_CODE_CONTROL_SCHEMA = "aegis.project-code-control-evidence/0.1.0"
PROJECT_CODE_CONTROL_PROFILE = "python.forward-finite-exclusion-code-control/0.1.0"
CODE_CONTROL_WITNESS_TEMPLATE = "(lambda: 0)()"
CODE_CONTROL_WITNESS_TEMPLATE_ID = "python.harmless-lambda-call/0.1.0"
MAX_CODE_CONTROL_EXCLUSIONS = 64
MAX_CODE_CONTROL_WITNESS_BYTES = 128
PROJECT_CODE_CONTROL_LIMITATIONS = (
    "development_semantic_evidence_not_violation_finding_or_security_verdict",
    "conditional_on_source_function_invocation_and_normal_prefix_execution",
    "pinned_input_is_treated_as_untrusted_by_policy_not_authorization_proof",
    "exact_source_string_identity_to_one_positional_builtin_eval_exec_operand",
    "only_finite_literal_disequalities_positive_equalities_remain_unknown",
    "syntax_witness_is_not_executed_and_is_not_an_exploit_or_effect_proof",
    "default_namespace_profile_no_extra_globals_locals_closure_operands",
    "upstream_partiality_and_runtime_identity_limitations_remain",
    "unsat_excludes_only_recorded_trace_empty_evidence_is_not_safe",
    "replay_validation_is_not_historical_solver_authentication",
)
