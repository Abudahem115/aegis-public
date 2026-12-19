"""Kinds of independently evaluated verifier constraints."""

from enum import StrEnum


class ConstraintKind(StrEnum):
    """Semantic question answered by one local solver evaluation."""

    CANDIDATE_PATH_FEASIBILITY = "candidate_path_feasibility"
    CANDIDATE_RULE_VIOLATION = "candidate_rule_violation"
