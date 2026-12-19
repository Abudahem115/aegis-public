"""Build one bounded Python interprocedural candidate terminal-function path constraint."""

from ....exceptions import ConstraintEncodingError
from ....parsers import ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from ...cfg import CFGCompleteness, CFGEdgeKind, CFGNodeKind, ModuleCFG
from ...constraints import ConstraintPath, PathLiteral, PathPredicate
from ...constraints.constraint_path_id import constraint_path_id
from ...constraints.constraint_path_order_key import constraint_path_order_key
from ...constraints.enumerate_candidate_cfg_paths import enumerate_candidate_cfg_paths
from ...constraints.limits import MAX_PATH_LITERALS, MAX_PATH_PREDICATES
from ...constraints.path_predicate_order_key import path_predicate_order_key
from ...contracts import ConstraintKind
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...interprocedural_constraints.constants import (
    INTERPROCEDURAL_CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION,
    INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE,
    INTERPROCEDURAL_CANDIDATE_PATH_LIMITATIONS,
)
from ...interprocedural_constraints.find_interprocedural_candidate_sink_cfg_node import (
    find_interprocedural_candidate_sink_cfg_node,
)
from ...interprocedural_constraints.interprocedural_candidate_path_constraint import (
    InterproceduralCandidatePathConstraint,
)
from ...interprocedural_constraints.interprocedural_candidate_path_constraint_id import (
    interprocedural_candidate_path_constraint_id,
)
from ...interprocedural_multihop import MultiHopCompleteness
from ...interprocedural_rules import (
    InterproceduralRuleCandidate,
    InterproceduralRuleResult,
)
from .python_condition_syntax_nodes import python_condition_syntax_nodes
from .python_function_constant_names import python_function_constant_names
from .python_function_nodes import python_function_nodes
from .python_path_predicate_for_condition import python_path_predicate_for_condition


def build_python_interprocedural_candidate_path_constraint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    result: InterproceduralRuleResult,
    candidate: InterproceduralRuleCandidate,
) -> InterproceduralCandidatePathConstraint:
    """Encode every bounded acyclic entry-to-sink path within the terminal function."""

    flow = candidate.evidence.multi_hop_flow
    if module.module_id != candidate.evidence.process_module_id:
        raise ConstraintEncodingError(
            "Supplied module does not own the candidate's terminal function.",
            f"Candidate: {candidate.candidate_id}.",
        )
    if snapshot.sha256 != candidate.evidence.process_source_sha256:
        raise ConstraintEncodingError(
            "Supplied snapshot does not match the candidate's terminal source.",
            f"Candidate: {candidate.candidate_id}.",
        )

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
        raise ConstraintEncodingError(
            "Candidate terminal function is absent from an upstream verifier contract.",
            f"Candidate: {candidate.candidate_id}.",
        )
    function_graph = function_graphs[0]
    function_flow = function_flows[0]
    sink_node = find_interprocedural_candidate_sink_cfg_node(function_graph, candidate)
    reasons: set[str] = set()
    if flow.completeness is not MultiHopCompleteness.COMPLETE:
        reasons.add("upstream_multi_hop_flow_partial")
    if function_graph.completeness is not CFGCompleteness.COMPLETE:
        reasons.add("upstream_cfg_partial")
    if function_flow.completeness is not DataFlowCompleteness.COMPLETE:
        reasons.add("upstream_data_flow_partial")
    discovered_paths = None
    if not reasons:
        discovered_paths = enumerate_candidate_cfg_paths(
            function_graph,
            sink_node.node_id,
        )
        reasons.update(discovered_paths.unsupported_reasons)
        if discovered_paths.omitted_cyclic_paths:
            # The cross-boundary consumers have not been taught the
            # difference between an under-approximated formula and a
            # complete one, so this keeps refusing exactly as it did.
            reasons.add("cyclic_candidate_path_not_encoded")
    predicates: tuple[PathPredicate, ...] = ()
    paths: tuple[ConstraintPath, ...] = ()
    if not reasons and discovered_paths is not None:
        nodes_by_id = {node.node_id: node for node in function_graph.nodes}
        condition_ids = {
            edge.source_node_id
            for path in discovered_paths.paths
            for edge in path
            if nodes_by_id[edge.source_node_id].kind is CFGNodeKind.CONDITION
        }
        condition_nodes = tuple(
            node for node in function_graph.nodes if node.node_id in condition_ids
        )
        language = load_python_language()
        tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
        matching_functions = tuple(
            node
            for node in python_function_nodes(tree.root_node)
            if node.start_byte == function_graph.span.start_byte
            and node.end_byte == function_graph.span.end_byte
        )
        if len(matching_functions) != 1:
            raise ConstraintEncodingError(
                "Candidate terminal function has no unique Python syntax node.",
                f"Definition: {function_graph.definition_id}.",
            )
        syntax_by_id = python_condition_syntax_nodes(
            matching_functions[0],
            condition_nodes,
        )
        # The terminal function's taint arrives in these definitions, so a
        # condition that reads one of their names is a guard on the value
        # reaching the sink -- refused rather than abstracted, the same rule
        # the intraprocedural constraint follows.
        seed_names = frozenset(
            definition.name
            for definition in function_flow.definitions
            if definition.definition_id in flow.terminal_seed_definition_ids
        )
        constant_names = python_function_constant_names(matching_functions[0])
        predicate_by_node: dict[str, PathPredicate] = {}
        predicate_by_id: dict[str, PathPredicate] = {}
        for condition_node in condition_nodes:
            syntax_node = syntax_by_id.get(condition_node.node_id)
            if syntax_node is None:
                reasons.add("condition_syntax_mapping_not_unique")
                continue
            fact = python_path_predicate_for_condition(
                syntax_node,
                condition_node.node_id,
                snapshot.content,
                function_flow,
                constant_names,
                seed_names,
            )
            if fact.unsupported_reason is not None:
                reasons.add(fact.unsupported_reason)
                continue
            if fact.predicate is None:
                raise ConstraintEncodingError(
                    "Python condition encoder returned no predicate or reason."
                )
            existing = predicate_by_id.get(fact.predicate.predicate_id)
            if existing is not None and existing != fact.predicate:
                raise ConstraintEncodingError(
                    "Python predicate identity collision was detected."
                )
            predicate_by_id[fact.predicate.predicate_id] = fact.predicate
            predicate_by_node[condition_node.node_id] = fact.predicate
        if len(predicate_by_id) > MAX_PATH_PREDICATES:
            reasons.add("path_predicate_budget_exceeded")
        built_paths: list[ConstraintPath] = []
        literal_count = 0
        if not reasons:
            for path_edges in discovered_paths.paths:
                literals = tuple(
                    PathLiteral(
                        cfg_node_id=edge.source_node_id,
                        predicate_id=predicate_by_node[
                            edge.source_node_id
                        ].predicate_id,
                        expected_value=edge.kind is CFGEdgeKind.TRUE,
                    )
                    for edge in path_edges
                    if nodes_by_id[edge.source_node_id].kind is CFGNodeKind.CONDITION
                )
                literal_count += len(literals)
                if literal_count > MAX_PATH_LITERALS:
                    reasons.add("path_literal_budget_exceeded")
                    break
                built_paths.append(
                    ConstraintPath(
                        path_id=constraint_path_id(
                            function_graph.entry_node_id,
                            path_edges,
                        ),
                        cfg_node_ids=(
                            function_graph.entry_node_id,
                            *(edge.target_node_id for edge in path_edges),
                        ),
                        edge_kinds=tuple(edge.kind for edge in path_edges),
                        literals=literals,
                    )
                )
        if not reasons:
            predicates = tuple(
                sorted(predicate_by_id.values(), key=path_predicate_order_key)
            )
            paths = tuple(sorted(built_paths, key=constraint_path_order_key))
    if reasons:
        predicates = ()
        paths = ()
    return InterproceduralCandidatePathConstraint(
        constraint_schema_version=INTERPROCEDURAL_CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION,
        constraint_id=interprocedural_candidate_path_constraint_id(
            candidate, snapshot.sha256
        ),
        constraint_kind=ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
        encoding_profile=INTERPROCEDURAL_CANDIDATE_PATH_ENCODING_PROFILE,
        rule_id=candidate.rule_id,
        rule_version=candidate.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=flow.sink_definition_id,
        source_sha256=snapshot.sha256,
        cfg_schema_version=graph.cfg_schema_version,
        data_flow_schema_version=data_flow.data_flow_schema_version,
        rule_result_schema_version=result.rule_result_schema_version,
        sink_cfg_node_id=sink_node.node_id,
        predicates=predicates,
        paths=paths,
        unsupported_reasons=tuple(sorted(reasons)),
        limitations=INTERPROCEDURAL_CANDIDATE_PATH_LIMITATIONS,
    )
