"""Immutable candidate-local rule-violation constraint."""

from dataclasses import dataclass

from ..constraints import CandidatePathConstraint
from ..contracts import ConstraintEvaluation, ConstraintKind
from ..neutralization import NeutralizationEvaluation


@dataclass(frozen=True, slots=True)
class CandidateViolationConstraint:
    """Compose path feasibility and context-bound neutralization provenance."""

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
    path_constraint: CandidatePathConstraint
    path_evaluation: ConstraintEvaluation
    neutralization_evaluation: NeutralizationEvaluation
    violation_predicate_value: bool | None
    unsupported_reasons: tuple[str, ...]
    limitations: tuple[str, ...]
