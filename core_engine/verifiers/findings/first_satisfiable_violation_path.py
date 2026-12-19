"""Canonical satisfying-path selection for the reviewed Boolean path IR."""

from ..constraints import (
    ConstraintPath,
    PathPredicateKind,
)
from ..constraints.path_supports_candidate_evidence import (
    path_supports_candidate_evidence,
)
from ..data_flow import ModuleDataFlow
from ..rules import RuleCandidate
from ..violations import CandidateViolationConstraint


def first_satisfiable_violation_path(
    constraint: CandidateViolationConstraint,
    data_flow: ModuleDataFlow,
    candidate: RuleCandidate,
) -> ConstraintPath | None:
    """Return the first satisfying path carrying candidate definitions in order."""

    if constraint.violation_predicate_value is not True:
        return None
    function_flows = tuple(
        item
        for item in data_flow.functions
        if item.definition_id == candidate.function_definition_id
    )
    if len(function_flows) != 1:
        return None
    definitions = {
        definition.definition_id: definition
        for definition in function_flows[0].definitions
    }
    if any(
        definition_id not in definitions
        for definition_id in candidate.evidence_definition_ids
    ):
        return None
    predicates = {
        predicate.predicate_id: predicate
        for predicate in constraint.path_constraint.predicates
    }
    for path in constraint.path_constraint.paths:
        if not path_supports_candidate_evidence(path, function_flows[0], candidate):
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
