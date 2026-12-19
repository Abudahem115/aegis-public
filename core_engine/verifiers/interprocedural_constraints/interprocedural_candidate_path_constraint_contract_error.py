"""Fail-closed validation for interprocedural candidate path-constraint IR."""

import re

from ...parsers import SourceSpan
from ...parsers.source_span_is_within import source_span_is_within
from ..cfg import CFGEdge, CFGEdgeKind, CFGNodeKind, ModuleCFG
from ..cfg.module_cfg_contract_error import module_cfg_contract_error
from ..constraints import ConstraintPath, PathLiteral, PathPredicate, PathPredicateKind
from ..constraints.constraint_path_id import constraint_path_id
from ..constraints.constraint_path_order_key import constraint_path_order_key
from ..constraints.limits import (
    MAX_CANDIDATE_PATHS,
    MAX_CFG_NODES_PER_CANDIDATE_PATH,
    MAX_CONSTRAINT_TEXT_LENGTH,
    MAX_CONSTRAINT_UNSUPPORTED_REASONS,
    MAX_PATH_LITERALS,
    MAX_PATH_PREDICATES,
)
from ..constraints.path_predicate_order_key import path_predicate_order_key
from ..contracts import ConstraintKind
from ..data_flow import ModuleDataFlow
from ..data_flow.module_data_flow_contract_error import module_data_flow_contract_error
from ..interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from .constants import (
    INTERPROCEDURAL_CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION,
    INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE,
    INTERPROCEDURAL_CANDIDATE_PATH_LIMITATIONS,
)
from .interprocedural_candidate_path_constraint import (
    InterproceduralCandidatePathConstraint,
)
from .interprocedural_candidate_path_constraint_id import (
    interprocedural_candidate_path_constraint_id,
)


def interprocedural_candidate_path_constraint_contract_error(
    constraint: object,
    graph: object,
    data_flow: object,
    result: object,
    candidate: object,
) -> str | None:
    """Return the first IR, provenance, or CFG-path contract violation."""

    if not isinstance(constraint, InterproceduralCandidatePathConstraint):
        return (
            f"Expected InterproceduralCandidatePathConstraint, "
            f"got {type(constraint).__name__}."
        )
    if not isinstance(graph, ModuleCFG):
        return f"Expected ModuleCFG, got {type(graph).__name__}."
    if not isinstance(data_flow, ModuleDataFlow):
        return f"Expected ModuleDataFlow, got {type(data_flow).__name__}."
    if not isinstance(result, InterproceduralRuleResult):
        return f"Expected InterproceduralRuleResult, got {type(result).__name__}."
    if not isinstance(candidate, InterproceduralRuleCandidate):
        return f"Expected InterproceduralRuleCandidate, got {type(candidate).__name__}."
    graph_error = module_cfg_contract_error(graph)
    if graph_error is not None:
        return f"Supplied ModuleCFG is invalid: {graph_error}"
    data_flow_error = module_data_flow_contract_error(data_flow, graph)
    if data_flow_error is not None:
        return f"Supplied ModuleDataFlow is invalid: {data_flow_error}"
    flow = candidate.evidence.multi_hop_flow
    if (
        not isinstance(result.candidates, tuple)
        or any(
            not isinstance(value, InterproceduralRuleCandidate)
            for value in result.candidates
        )
        or not isinstance(candidate.candidate_id, str)
        or not candidate.candidate_id
        or "\x00" in candidate.candidate_id
        or not isinstance(candidate.rule_id, str)
        or not candidate.rule_id
        or "\x00" in candidate.rule_id
        or not isinstance(candidate.rule_version, str)
        or not candidate.rule_version
        or "\x00" in candidate.rule_version
        or not isinstance(candidate.evidence.process_module_id, str)
        or not candidate.evidence.process_module_id
        or "\x00" in candidate.evidence.process_module_id
        or not isinstance(flow.sink_definition_id, str)
        or not flow.sink_definition_id
        or "\x00" in flow.sink_definition_id
        or not isinstance(flow.sink_span, SourceSpan)
    ):
        return "Rule result or candidate identity is malformed."
    function_graphs = tuple(
        value
        for value in graph.functions
        if value.definition_id == flow.sink_definition_id
    )
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == flow.sink_definition_id
    )
    if len(function_graphs) != 1 or len(function_flows) != 1:
        return (
            "Candidate terminal function must exist exactly once in CFG and Data Flow."
        )
    function_graph = function_graphs[0]
    function_flow = function_flows[0]
    if (
        constraint.constraint_schema_version
        != INTERPROCEDURAL_CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION
        or constraint.constraint_kind is not ConstraintKind.CANDIDATE_PATH_FEASIBILITY
        or constraint.encoding_profile
        != INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE
        or not isinstance(constraint.source_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", constraint.source_sha256) is None
        or constraint.constraint_id
        != interprocedural_candidate_path_constraint_id(
            candidate, constraint.source_sha256
        )
        or constraint.rule_id != candidate.rule_id
        or constraint.rule_version != candidate.rule_version
        or constraint.candidate_id != candidate.candidate_id
        or constraint.module_id != candidate.evidence.process_module_id
        or constraint.function_definition_id != flow.sink_definition_id
        or constraint.source_sha256 != graph.source_sha256
        or constraint.source_sha256 != data_flow.source_sha256
        or constraint.source_sha256 != candidate.evidence.process_source_sha256
        or constraint.cfg_schema_version != graph.cfg_schema_version
        or constraint.data_flow_schema_version != data_flow.data_flow_schema_version
        or constraint.rule_result_schema_version != result.rule_result_schema_version
        or candidate not in result.candidates
    ):
        return "Path constraint identity, schema, or source provenance is malformed."
    nodes_by_id = {node.node_id: node for node in function_graph.nodes}
    if (
        not isinstance(constraint.sink_cfg_node_id, str)
        or not constraint.sink_cfg_node_id
        or "\x00" in constraint.sink_cfg_node_id
    ):
        return "Path constraint sink identity is malformed."
    sink_node = nodes_by_id.get(constraint.sink_cfg_node_id)
    if (
        sink_node is None
        or sink_node.kind in {CFGNodeKind.ENTRY, CFGNodeKind.EXIT}
        or not source_span_is_within(flow.sink_span, sink_node.span)
    ):
        return "Path constraint sink does not own the candidate sink span."
    if constraint.limitations != INTERPROCEDURAL_CANDIDATE_PATH_LIMITATIONS:
        return "Path constraint limitations must be exact and explicitly ordered."
    if (
        not isinstance(constraint.unsupported_reasons, tuple)
        or len(constraint.unsupported_reasons) > MAX_CONSTRAINT_UNSUPPORTED_REASONS
        or any(
            not isinstance(reason, str)
            or not reason
            or "\x00" in reason
            or len(reason) > MAX_CONSTRAINT_TEXT_LENGTH
            for reason in constraint.unsupported_reasons
        )
        or constraint.unsupported_reasons
        != tuple(sorted(set(constraint.unsupported_reasons)))
    ):
        return "Constraint unsupported reasons must be bounded, unique, and ordered."
    if (
        not isinstance(constraint.predicates, tuple)
        or len(constraint.predicates) > MAX_PATH_PREDICATES
        or any(
            not isinstance(predicate, PathPredicate)
            for predicate in constraint.predicates
        )
        or any(
            not isinstance(predicate.predicate_id, str)
            or not predicate.predicate_id
            or "\x00" in predicate.predicate_id
            for predicate in constraint.predicates
        )
        or constraint.predicates
        != tuple(sorted(constraint.predicates, key=path_predicate_order_key))
    ):
        return "Constraint predicates must be a bounded explicitly ordered tuple."
    definition_ids = {
        definition.definition_id for definition in function_flow.definitions
    }
    predicate_ids: list[str] = []
    for predicate in constraint.predicates:
        predicate_ids.append(predicate.predicate_id)
        if (
            not isinstance(predicate.predicate_id, str)
            or not predicate.predicate_id
            or "\x00" in predicate.predicate_id
            or len(predicate.predicate_id) > MAX_CONSTRAINT_TEXT_LENGTH
            or not isinstance(predicate.kind, PathPredicateKind)
            or not isinstance(predicate.definition_ids, tuple)
            or any(
                not isinstance(value, str) or not value or "\x00" in value
                for value in predicate.definition_ids
            )
            or predicate.definition_ids != tuple(sorted(set(predicate.definition_ids)))
            or any(value not in definition_ids for value in predicate.definition_ids)
            or (
                predicate.kind is PathPredicateKind.BOOLEAN_SYMBOL
                and (
                    # One or more: the symbol's identity carries every
                    # definition that may reach the condition. Zero would leave
                    # nothing to name it after.
                    not predicate.definition_ids
                    or predicate.constant_value is not None
                )
            )
            or (
                predicate.kind is PathPredicateKind.OPAQUE_CONDITION
                and (
                    # The opposite requirement to BOOLEAN_SYMBOL, and the
                    # reason it is a separate kind: an opaque condition names
                    # no definitions because there are none to name, and
                    # carrying any would claim evidence it does not have.
                    predicate.definition_ids
                    or predicate.constant_value is not None
                )
            )
            or (
                predicate.kind is PathPredicateKind.BOOLEAN_CONSTANT
                and (
                    predicate.definition_ids
                    or not isinstance(predicate.constant_value, bool)
                )
            )
        ):
            return "Path constraint contains a malformed predicate."
    if len(predicate_ids) != len(set(predicate_ids)):
        return "Path predicate identifiers must be unique."
    if (
        not isinstance(constraint.paths, tuple)
        or len(constraint.paths) > MAX_CANDIDATE_PATHS
        or any(not isinstance(path, ConstraintPath) for path in constraint.paths)
        or any(
            not isinstance(path.path_id, str)
            or not path.path_id
            or "\x00" in path.path_id
            for path in constraint.paths
        )
        or constraint.paths
        != tuple(sorted(constraint.paths, key=constraint_path_order_key))
    ):
        return "Constraint paths must be a bounded explicitly ordered tuple."
    if constraint.unsupported_reasons:
        if constraint.paths or constraint.predicates:
            return "An unsupported constraint must not expose a partial formula."
        return None
    if not constraint.paths:
        return "A supported path constraint must contain at least one path."
    path_ids: list[str] = []
    literal_count = 0
    graph_edges = set(function_graph.edges)
    for path in constraint.paths:
        path_ids.append(path.path_id)
        if (
            not isinstance(path.path_id, str)
            or not path.path_id
            or "\x00" in path.path_id
            or not isinstance(path.cfg_node_ids, tuple)
            or not path.cfg_node_ids
            or len(path.cfg_node_ids) > MAX_CFG_NODES_PER_CANDIDATE_PATH
            or path.cfg_node_ids[0] != function_graph.entry_node_id
            or path.cfg_node_ids[-1] != constraint.sink_cfg_node_id
            or any(
                not isinstance(node_id, str) or not node_id or "\x00" in node_id
                for node_id in path.cfg_node_ids
            )
            or len(path.cfg_node_ids) != len(set(path.cfg_node_ids))
            or any(node_id not in nodes_by_id for node_id in path.cfg_node_ids)
            or not isinstance(path.edge_kinds, tuple)
            or len(path.edge_kinds) + 1 != len(path.cfg_node_ids)
            or any(not isinstance(kind, CFGEdgeKind) for kind in path.edge_kinds)
            or not isinstance(path.literals, tuple)
            or any(not isinstance(value, PathLiteral) for value in path.literals)
        ):
            return "Constraint contains a malformed CFG path."
        path_edges = tuple(
            CFGEdge(source, target, kind)
            for source, target, kind in zip(
                path.cfg_node_ids[:-1],
                path.cfg_node_ids[1:],
                path.edge_kinds,
                strict=True,
            )
        )
        if any(
            edge not in graph_edges for edge in path_edges
        ) or path.path_id != constraint_path_id(
            function_graph.entry_node_id, path_edges
        ):
            return "Constraint path does not exactly match immutable CFG edges."
        expected_condition_steps = tuple(
            (edge.source_node_id, edge.kind is CFGEdgeKind.TRUE)
            for edge in path_edges
            if nodes_by_id[edge.source_node_id].kind is CFGNodeKind.CONDITION
        )
        actual_condition_steps = tuple(
            (literal.cfg_node_id, literal.expected_value) for literal in path.literals
        )
        if actual_condition_steps != expected_condition_steps or any(
            literal.predicate_id not in predicate_ids
            or not isinstance(literal.expected_value, bool)
            for literal in path.literals
        ):
            return "Path literals must exactly cover ordered condition transfers."
        literal_count += len(path.literals)
        if literal_count > MAX_PATH_LITERALS:
            return "Path constraint literal budget was exceeded."
    if len(path_ids) != len(set(path_ids)):
        return "Constraint path identifiers must be unique."
    return None
