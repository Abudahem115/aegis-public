"""Build one bounded Python candidate-local path constraint.

Only the paths that support this candidate's claim are encoded, and what
"support" means is the family's own question -- `path_supports_candidate_evidence`
asks it. For a value flow it is `path_carries_definitions_in_order`: a formula
over every route to the sink answers whether the *call* is reachable, and a
finding claims something stronger, that the tainted value reaches it. Those
come apart whenever a constant decides a branch, and encoding the weaker
question would let the solver say SAT about a flow that cannot happen.

For CWE-457 the claim is the opposite shape -- a route that reaches the read
*without* binding the name -- so requiring the binding on the path would ask
for the very thing the finding says did not happen.

An empty path set is a real answer either way. The solver reads it as `False`
and returns UNSAT, which says no encoded route supports the claim, and
`exhaustive_paths` says whether that was every route or only the acyclic ones.
That distinction matters here: a definition inside a loop body is on no acyclic
route to a sink after the loop, so a value flow through one produces the same
emptiness while the program can perform it every time -- UNSAT over a declared
partial encoding, not a proof of impossibility.
"""

from ....exceptions import ConstraintEncodingError
from ....parsers import ProjectModule
from ....parsers.languages.python.load_python_language import load_python_language
from ....parsers.languages.python.parse_valid_python_tree import parse_valid_python_tree
from ....validation import FileSnapshot
from ...cfg import CFGCompleteness, CFGEdgeKind, CFGNodeKind, ModuleCFG
from ...constraints import (
    CandidatePathConstraint,
    ConstraintPath,
    PathLiteral,
    PathPredicate,
)
from ...constraints.candidate_path_constraint_id import candidate_path_constraint_id
from ...constraints.constants import (
    CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION,
    CANDIDATE_PATH_ENCODING_PROFILE,
    CANDIDATE_PATH_LIMITATIONS,
)
from ...constraints.constraint_path_id import constraint_path_id
from ...constraints.constraint_path_order_key import constraint_path_order_key
from ...constraints.enumerate_candidate_cfg_paths import enumerate_candidate_cfg_paths
from ...constraints.find_candidate_sink_cfg_node import find_candidate_sink_cfg_node
from ...constraints.limits import MAX_PATH_LITERALS, MAX_PATH_PREDICATES
from ...constraints.names_established_before_node import (
    names_established_before_node,
)
from ...constraints.path_predicate_order_key import path_predicate_order_key
from ...constraints.path_supports_candidate_evidence import (
    path_supports_candidate_evidence,
)
from ...contracts import ConstraintKind, VerificationExecutionStatus
from ...data_flow import DataFlowCompleteness, ModuleDataFlow
from ...rules import RuleCandidate, TaintRuleDefinition, TaintRuleResult
from ...taint import ModuleTaint, TaintScopeCoverage, UnsupportedTaint
from .python_candidate_scope_is_self_contained import (
    python_candidate_scope_is_self_contained,
)
from .python_condition_syntax_nodes import python_condition_syntax_nodes
from .python_function_constant_names import python_function_constant_names
from .python_function_nodes import python_function_nodes
from .python_nonraising_statement_spans import python_nonraising_statement_spans
from .python_path_predicate_for_condition import python_path_predicate_for_condition


def build_python_candidate_path_constraint(
    snapshot: FileSnapshot,
    module: ProjectModule,
    graph: ModuleCFG,
    data_flow: ModuleDataFlow,
    module_taint: ModuleTaint,
    rule: TaintRuleDefinition,
    rule_result: TaintRuleResult,
    candidate: RuleCandidate,
) -> CandidatePathConstraint:
    """Encode every bounded acyclic entry-to-sink path in the reviewed subset."""

    function_graphs = tuple(
        value
        for value in graph.functions
        if value.definition_id == candidate.function_definition_id
    )
    function_flows = tuple(
        value
        for value in data_flow.functions
        if value.definition_id == candidate.function_definition_id
    )
    if len(function_graphs) != 1 or len(function_flows) != 1:
        raise ConstraintEncodingError(
            "Candidate function is absent from an upstream verifier contract.",
            f"Candidate: {candidate.candidate_id}.",
        )
    function_graph = function_graphs[0]
    function_flow = function_flows[0]
    function_taints = tuple(
        value
        for value in module_taint.functions
        if value.definition_id == candidate.function_definition_id
    )
    scoped_dynamic_code_prefix = (
        module_taint.scope_coverage
        is TaintScopeCoverage.FUNCTION_LOCAL_DYNAMIC_CODE_SINK_PREFIX_PATHS
        and len(function_taints) == 1
        and bool(function_flow.unsupported)
        and all(
            item.syntax_kind == "dynamic_namespace"
            for item in function_flow.unsupported
        )
        and function_taints[0].unsupported
        == tuple(
            UnsupportedTaint(
                syntax_kind="dynamic_code_sink_namespace_boundary",
                span=item.span,
                reason=(
                    "Dynamic code namespace effects remain outside the exact "
                    "candidate-prefix flow proof."
                ),
            )
            for item in function_flow.unsupported
        )
    )
    sink_node = find_candidate_sink_cfg_node(function_graph, candidate)
    reasons: set[str] = set()
    if (
        rule_result.execution_status is not VerificationExecutionStatus.COMPLETE
        and not scoped_dynamic_code_prefix
        and not python_candidate_scope_is_self_contained(
            graph, data_flow, module_taint, candidate
        )
    ):
        reasons.add("upstream_rule_result_partial")
    if function_graph.completeness is not CFGCompleteness.COMPLETE:
        reasons.add("upstream_cfg_partial")
    if (
        function_flow.completeness is not DataFlowCompleteness.COMPLETE
        and not scoped_dynamic_code_prefix
    ):
        reasons.add("upstream_data_flow_partial")
    discovered_paths = None
    exhaustive_paths = True
    if not reasons:
        discovered_paths = enumerate_candidate_cfg_paths(
            function_graph,
            sink_node.node_id,
        )
        reasons.update(discovered_paths.unsupported_reasons)
        exhaustive_paths = not discovered_paths.omitted_cyclic_paths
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
                "Candidate function has no unique Python syntax node.",
                f"Definition: {function_graph.definition_id}.",
            )
        syntax_by_id = python_condition_syntax_nodes(
            matching_functions[0],
            condition_nodes,
        )
        definitions_by_id = {
            definition.definition_id: definition
            for definition in function_flow.definitions
        }
        if any(
            definition_id not in definitions_by_id
            for definition_id in candidate.evidence_definition_ids
        ):
            raise ConstraintEncodingError(
                "Candidate evidence names a definition the flow does not have.",
                f"Candidate: {candidate.candidate_id}.",
            )
        # The names this candidate's taint is carried in, grouped by where
        # each is established. A condition can only be a guard on a value some
        # route established before reaching it -- see
        # `names_established_before_node` for the two programs this tells
        # apart.
        flow_names_by_cfg_node: dict[str, frozenset[str]] = {}
        for definition_id in candidate.evidence_definition_ids:
            definition = definitions_by_id[definition_id]
            flow_names_by_cfg_node[definition.cfg_node_id] = frozenset(
                {definition.name}
            ) | flow_names_by_cfg_node.get(definition.cfg_node_id, frozenset())
        constant_names = python_function_constant_names(matching_functions[0])
        nonraising = python_nonraising_statement_spans(matching_functions[0].child_by_field_name("body"))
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
                names_established_before_node(
                    discovered_paths.paths,
                    function_graph.entry_node_id,
                    condition_node.node_id,
                    flow_names_by_cfg_node,
                ),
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
                if candidate.cwe_id == "CWE-457":
                    seen_conditions: dict[bytes, bool] = {}
                    contradictory = False
                    for edge in path_edges:
                        syntax_node = syntax_by_id.get(edge.source_node_id)
                        if syntax_node is None:
                            continue
                        text = snapshot.content[syntax_node.start_byte:syntax_node.end_byte]
                        value = edge.kind is CFGEdgeKind.TRUE
                        if text in seen_conditions and seen_conditions[text] != value:
                            contradictory = True
                        seen_conditions[text] = value
                    if contradictory:
                        # No value-stability proof exists for two evaluations.
                        # Omit this ambiguous witness, never claim UNSAT from it.
                        exhaustive_paths = False
                        continue
                if candidate.cwe_id == "CWE-457" and any(
                    edge.kind is CFGEdgeKind.EXCEPT
                    and (nodes_by_id[edge.source_node_id].span.start_byte,
                         nodes_by_id[edge.source_node_id].span.end_byte) in nonraising
                    for edge in path_edges
                ):
                    continue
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
                candidate_path = ConstraintPath(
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
                if path_supports_candidate_evidence(
                    candidate_path, function_flow, candidate
                ):
                    built_paths.append(candidate_path)
        if not reasons:
            paths = tuple(sorted(built_paths, key=constraint_path_order_key))
            # Only the predicates the surviving paths actually mention. A
            # predicate no literal names is a free variable the solver can
            # set either way, and leaving it in the formula would make the
            # digest depend on branches this candidate never takes.
            named = {
                literal.predicate_id for path in paths for literal in path.literals
            }
            predicates = tuple(
                sorted(
                    (
                        predicate
                        for predicate_id, predicate in predicate_by_id.items()
                        if predicate_id in named
                    ),
                    key=path_predicate_order_key,
                )
            )
    if reasons:
        predicates = ()
        paths = ()
    return CandidatePathConstraint(
        constraint_schema_version=CANDIDATE_PATH_CONSTRAINT_SCHEMA_VERSION,
        constraint_id=candidate_path_constraint_id(candidate, snapshot.sha256),
        constraint_kind=ConstraintKind.CANDIDATE_PATH_FEASIBILITY,
        encoding_profile=CANDIDATE_PATH_ENCODING_PROFILE,
        rule_id=rule.rule_id,
        rule_version=rule.rule_version,
        candidate_id=candidate.candidate_id,
        module_id=module.module_id,
        function_definition_id=candidate.function_definition_id,
        source_sha256=snapshot.sha256,
        cfg_schema_version=graph.cfg_schema_version,
        data_flow_schema_version=data_flow.data_flow_schema_version,
        taint_schema_version=module_taint.taint_schema_version,
        rule_result_schema_version=rule_result.rule_result_schema_version,
        sink_cfg_node_id=sink_node.node_id,
        predicates=predicates,
        paths=paths,
        unsupported_reasons=tuple(sorted(reasons)),
        # An unsupported constraint exposes no formula, so there is no
        # under-approximation to declare and the contract refuses one.
        exhaustive_paths=exhaustive_paths or bool(reasons),
        limitations=CANDIDATE_PATH_LIMITATIONS,
    )
