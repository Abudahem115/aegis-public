"""Explicitly ordered raw values for the current interprocedural finding bounds profile."""

from ..cfg.limits import (
    MAX_CFG_CONDITION_DEPTH,
    MAX_CFG_EDGES_PER_FUNCTION,
    MAX_CFG_NODES_PER_FUNCTION,
)
from ..constraints.limits import (
    MAX_CANDIDATE_PATHS,
    MAX_CFG_NODES_PER_CANDIDATE_PATH,
    MAX_CFG_TRANSITION_INSPECTIONS,
    MAX_CONSTRAINT_TEXT_LENGTH,
    MAX_CONSTRAINT_UNSUPPORTED_REASONS,
    MAX_PATH_LITERALS,
    MAX_PATH_PREDICATES,
)
from ..contracts.finding_limits import (
    MAX_FINDING_ANALYSIS_BOUNDS,
    MAX_FINDING_LIMITATIONS,
    MAX_FINDING_MESSAGE_LENGTH,
    MAX_FINDING_NEUTRALIZATION_EVIDENCE,
    MAX_FINDING_PROTECTED_SOURCE_SPANS,
    MAX_FINDING_TARGET_PATH_PARTS,
    MAX_FINDING_TEXT_LENGTH,
    MAX_FINDING_WITNESS_LITERALS,
    MAX_FINDING_WITNESS_NODES,
)
from ..contracts.solver_limits_constants import (
    MAX_SOLVER_RESOURCE_LIMIT,
    MAX_SOLVER_TIMEOUT_MS,
    MIN_SOLVER_RESOURCE_LIMIT,
    MIN_SOLVER_TIMEOUT_MS,
)
from ..data_flow.limits import (
    MAX_DATA_FLOW_STATE_PAIRS_PER_FUNCTION,
    MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION,
    MAX_DEFINITIONS_PER_FUNCTION,
    MAX_REACHING_EDGES_PER_FUNCTION,
    MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION,
    MAX_USES_PER_FUNCTION,
)
from ..interprocedural_multihop.limits import (
    MAX_CALL_CHAINS_PER_PROJECT,
    MAX_CYCLE_RECORDS_PER_PROJECT,
    MAX_EDGES_VISITED_PER_PROJECT,
    MAX_EVIDENCE_RECORDS_PER_PROJECT,
    MAX_INITIAL_SEEDS_PER_PROJECT,
    MAX_INTERPROCEDURAL_DEPTH,
    MAX_MULTI_HOP_STATES_PER_PROJECT,
)
from ..neutralization.limits import (
    MAX_NEUTRALIZATION_DEFINITION_DEPTH,
    MAX_NEUTRALIZATION_EVIDENCE,
    MAX_NEUTRALIZATION_EXPRESSION_NODES,
    MAX_NEUTRALIZATION_FUNCTION_SYNTAX_NODES,
    MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS,
    MAX_NEUTRALIZATION_REASON_CODES,
    MAX_NEUTRALIZATION_TEXT_LENGTH,
)

CURRENT_INTERPROCEDURAL_FINDING_ANALYSIS_BOUND_PAIRS: tuple[tuple[str, int], ...] = (
    ("cfg.max_condition_depth", MAX_CFG_CONDITION_DEPTH),
    ("cfg.max_edges_per_function", MAX_CFG_EDGES_PER_FUNCTION),
    ("cfg.max_nodes_per_function", MAX_CFG_NODES_PER_FUNCTION),
    ("constraints.max_candidate_paths", MAX_CANDIDATE_PATHS),
    (
        "constraints.max_cfg_nodes_per_candidate_path",
        MAX_CFG_NODES_PER_CANDIDATE_PATH,
    ),
    (
        "constraints.max_cfg_transition_inspections",
        MAX_CFG_TRANSITION_INSPECTIONS,
    ),
    ("constraints.max_constraint_text_length", MAX_CONSTRAINT_TEXT_LENGTH),
    (
        "constraints.max_constraint_unsupported_reasons",
        MAX_CONSTRAINT_UNSUPPORTED_REASONS,
    ),
    ("constraints.max_path_literals", MAX_PATH_LITERALS),
    ("constraints.max_path_predicates", MAX_PATH_PREDICATES),
    ("data_flow.max_definitions_per_function", MAX_DEFINITIONS_PER_FUNCTION),
    (
        "data_flow.max_reaching_edges_per_function",
        MAX_REACHING_EDGES_PER_FUNCTION,
    ),
    ("data_flow.max_state_pairs_per_function", MAX_DATA_FLOW_STATE_PAIRS_PER_FUNCTION),
    (
        "data_flow.max_unsupported_per_function",
        MAX_UNSUPPORTED_DATA_FLOW_PER_FUNCTION,
    ),
    ("data_flow.max_uses_per_function", MAX_USES_PER_FUNCTION),
    (
        "data_flow.max_worklist_steps_per_function",
        MAX_DATA_FLOW_WORKLIST_STEPS_PER_FUNCTION,
    ),
    ("finding.max_analysis_bounds", MAX_FINDING_ANALYSIS_BOUNDS),
    ("finding.max_limitations", MAX_FINDING_LIMITATIONS),
    ("finding.max_message_length", MAX_FINDING_MESSAGE_LENGTH),
    ("finding.max_neutralization_evidence", MAX_FINDING_NEUTRALIZATION_EVIDENCE),
    ("finding.max_protected_source_spans", MAX_FINDING_PROTECTED_SOURCE_SPANS),
    ("finding.max_target_path_parts", MAX_FINDING_TARGET_PATH_PARTS),
    ("finding.max_text_length", MAX_FINDING_TEXT_LENGTH),
    ("finding.max_witness_literals", MAX_FINDING_WITNESS_LITERALS),
    ("finding.max_witness_nodes", MAX_FINDING_WITNESS_NODES),
    ("multi_hop.max_call_chains_per_project", MAX_CALL_CHAINS_PER_PROJECT),
    ("multi_hop.max_cycle_records_per_project", MAX_CYCLE_RECORDS_PER_PROJECT),
    ("multi_hop.max_edges_visited_per_project", MAX_EDGES_VISITED_PER_PROJECT),
    ("multi_hop.max_evidence_records_per_project", MAX_EVIDENCE_RECORDS_PER_PROJECT),
    ("multi_hop.max_initial_seeds_per_project", MAX_INITIAL_SEEDS_PER_PROJECT),
    ("multi_hop.max_interprocedural_depth", MAX_INTERPROCEDURAL_DEPTH),
    ("multi_hop.max_states_per_project", MAX_MULTI_HOP_STATES_PER_PROJECT),
    (
        "neutralization.max_definition_depth",
        MAX_NEUTRALIZATION_DEFINITION_DEPTH,
    ),
    ("neutralization.max_evidence", MAX_NEUTRALIZATION_EVIDENCE),
    (
        "neutralization.max_expression_nodes",
        MAX_NEUTRALIZATION_EXPRESSION_NODES,
    ),
    (
        "neutralization.max_function_syntax_nodes",
        MAX_NEUTRALIZATION_FUNCTION_SYNTAX_NODES,
    ),
    (
        "neutralization.max_protected_source_spans",
        MAX_NEUTRALIZATION_PROTECTED_SOURCE_SPANS,
    ),
    ("neutralization.max_reason_codes", MAX_NEUTRALIZATION_REASON_CODES),
    ("neutralization.max_text_length", MAX_NEUTRALIZATION_TEXT_LENGTH),
    ("solver.max_resource_limit", MAX_SOLVER_RESOURCE_LIMIT),
    ("solver.max_timeout_ms", MAX_SOLVER_TIMEOUT_MS),
    ("solver.min_resource_limit", MIN_SOLVER_RESOURCE_LIMIT),
    ("solver.min_timeout_ms", MIN_SOLVER_TIMEOUT_MS),
)
