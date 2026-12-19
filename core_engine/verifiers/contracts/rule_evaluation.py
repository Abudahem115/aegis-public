"""Immutable execution record for one versioned security rule."""

from dataclasses import dataclass

from .constraint_evaluation import ConstraintEvaluation
from .verification_execution_status import VerificationExecutionStatus


@dataclass(frozen=True, slots=True)
class RuleEvaluation:
    """Keep rule execution state separate from every constraint outcome."""

    rule_evaluation_schema_version: str
    rule_id: str
    rule_version: str
    cwe_id: str
    execution_status: VerificationExecutionStatus
    constraint_evaluations: tuple[ConstraintEvaluation, ...]
    uncertainty_reasons: tuple[str, ...]
