"""Versioned bounds for neutral project-wide process evidence."""

from ..interprocedural_multihop.limits import MAX_EVIDENCE_RECORDS_PER_PROJECT

PROJECT_PROCESS_EXECUTION_SCHEMA = "aegis.project-process-execution/0.1.0"
MAX_PROJECT_PROCESS_ASSESSMENTS = MAX_EVIDENCE_RECORDS_PER_PROJECT
MAX_PROJECT_PROCESS_REASON_CODES = 64
MAX_PROJECT_PROCESS_REASON_CODE_LENGTH = 128
PROJECT_PROCESS_EXECUTION_LIMITATIONS = (
    "development_evidence_only_no_cwe_finding_or_security_verdict",
    "context_bound_control_kind_does_not_establish_safe_execution",
    "argument_control_retains_unmodeled_target_program_semantics",
    "upstream_tracking_completeness_and_uncertainty_are_not_upgraded",
    "source_replay_is_required_to_authenticate_derived_process_context",
    "empty_assessments_do_not_establish_safety_or_complete_coverage",
    "existing_tracking_and_process_analysis_resource_limits_apply",
)
