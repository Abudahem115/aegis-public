"""Version and exact reviewed scope of the M13.2 security bridge."""

INTERPROCEDURAL_TAINT_SCHEMA_VERSION = "0.1.0"

INTERPROCEDURAL_TAINT_LIMITATIONS = (
    "explicit_selected_bindings_only",
    "no_process_execution_or_cwe_interpretation",
    "no_return_propagation",
    "one_call_boundary_hop_only",
    "precomputed_cfg_data_flow_and_local_taint_only",
)
