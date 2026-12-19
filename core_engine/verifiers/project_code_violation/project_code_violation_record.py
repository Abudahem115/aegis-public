"""Retain one source assessment and one separate violation evaluation."""

from dataclasses import dataclass

from ..contracts import ConstraintEvaluation
from ..project_code_control.code_control_assessment import CodeControlAssessment
from .project_code_violation_constraint import ProjectCodeViolationConstraint


@dataclass(frozen=True, slots=True)
class ProjectCodeViolationRecord:
    control_assessment: CodeControlAssessment
    constraint: ProjectCodeViolationConstraint
    evaluation: ConstraintEvaluation
