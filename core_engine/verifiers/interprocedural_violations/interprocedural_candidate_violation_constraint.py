"""Immutable interprocedural candidate-local rule-violation constraint."""

from dataclasses import dataclass

from ..contracts import ConstraintEvaluation, ConstraintKind
from ..interprocedural_constraints import InterproceduralCandidatePathConstraint
from ..interprocedural_neutralization import InterproceduralNeutralizationEvaluation


@dataclass(frozen=True, slots=True)
class InterproceduralCandidateViolationConstraint:
    """Compose terminal-function path feasibility and neutralization provenance."""

    constraint_schema_version: str
    constraint_id: str
    constraint_kind: ConstraintKind
    encoding_profile: str
    rule_id: str
    rule_version: str
    candidate_id: str
    module_id: str
    function_definition_id: str
    source_sha256: str
    path_constraint: InterproceduralCandidatePathConstraint
    path_evaluation: ConstraintEvaluation
    neutralization_evaluation: InterproceduralNeutralizationEvaluation
    violation_predicate_value: bool | None
    unsupported_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
