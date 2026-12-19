"""Explicit development-only tracking contract and resource bounds."""

PROJECT_TAINT_TRACKING_SCHEMA_VERSION = "aegis.project-taint-tracking/0.1.0"
MAX_PROJECT_TRACKING_POLICIES = 8
PROJECT_TRACKING_LIMITATIONS = (
    "tracking_only_no_security_verdict",
    "source_and_sink_identity_not_proven",
    "cross_function_path_feasibility_not_proven",
    "empty_flows_do_not_establish_safety_or_complete_coverage",
    "existing_multi_hop_depth_and_resource_limits_apply",
)
