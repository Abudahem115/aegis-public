"""Canonical satisfying-path selection for the interprocedural Boolean path IR."""

from itertools import pairwise

from ..constraints import ConstraintPath, PathPredicateKind
from ..data_flow import ModuleDataFlow
from ..interprocedural_rules import InterproceduralRuleCandidate
from ..interprocedural_violations import InterproceduralCandidateViolationConstraint


def first_satisfiable_interprocedural_violation_path(
    constraint: InterproceduralCandidateViolationConstraint,
    data_flow: ModuleDataFlow,
    candidate: InterproceduralRuleCandidate,
) -> ConstraintPath | None:
    """Return the first satisfying path carrying the terminal seed in order."""

    if constraint.violation_predicate_value is not True:
        return None
    flow = candidate.evidence.multi_hop_flow
    function_flows = tuple(
        item
        for item in data_flow.functions
        if item.definition_id == flow.sink_definition_id
    )
    if len(function_flows) != 1:
        return None
    definitions = {
        definition.definition_id: definition
        for definition in function_flows[0].definitions
    }
    if any(
        definition_id not in definitions
        for definition_id in flow.terminal_seed_definition_ids
    ):
        return None
    required_cfg_node_ids = tuple(
        definitions[definition_id].cfg_node_id
        for definition_id in flow.terminal_seed_definition_ids
    )
    predicates = {
        predicate.predicate_id: predicate
        for predicate in constraint.path_constraint.predicates
    }
    for path in constraint.path_constraint.paths:
        required_positions = tuple(
            path.cfg_node_ids.index(node_id)
            for node_id in required_cfg_node_ids
            if node_id in path.cfg_node_ids
        )
        if len(required_positions) != len(required_cfg_node_ids) or any(
            current < previous for previous, current in pairwise(required_positions)
        ):
            continue
        assignments: dict[str, bool] = {}
        satisfiable = True
        for literal in path.literals:
            previous = assignments.get(literal.predicate_id)
            if previous is not None and previous is not literal.expected_value:
                satisfiable = False
                break
            assignments[literal.predicate_id] = literal.expected_value
            predicate = predicates[literal.predicate_id]
            if (
                predicate.kind is PathPredicateKind.BOOLEAN_CONSTANT
                and predicate.constant_value is not literal.expected_value
            ):
                satisfiable = False
                break
        if satisfiable:
            return path
    return None
