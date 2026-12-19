"""Retained per-candidate interprocedural solver outcome, SAT/UNSAT/UNKNOWN alike.

InterproceduralRuleResult is deliberately pre-solver ("no solver truth
values"), and InterproceduralFinding exists only for SAT candidates. Before
this type, an UNSAT candidate left no record at all and an UNKNOWN one left
only a reason-coded ProjectVerificationLimitation -- so the exact solver
decision behind an abstention could not be recovered from the result. This
is the interprocedural counterpart to RuleEvaluation.constraint_evaluations
on the intraprocedural side: it retains the decision, never re-derives it.
"""

from dataclasses import dataclass

from ..contracts import ConstraintEvaluation
from ..neutralization import NeutralizationOutcome


@dataclass(frozen=True, slots=True)
class InterproceduralCandidateEvaluation:
    """Bind one candidate to the exact solver outcomes that decided it."""

    candidate_id: str
    rule_id: str
    rule_version: str
    cwe_id: str
    path_evaluation: ConstraintEvaluation
    violation_evaluation: ConstraintEvaluation
    neutralization_outcome: NeutralizationOutcome
    produced_finding: bool
