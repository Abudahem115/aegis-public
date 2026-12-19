"""Keep every constraint beside its outcome; neither is a project verdict."""

from dataclasses import dataclass

from ..contracts import ConstraintEvaluation
from .project_code_path_constraint import ProjectCodePathConstraint


@dataclass(frozen=True, slots=True)
class ProjectCodePathEvaluation:
    constraint: ProjectCodePathConstraint
    evaluation: ConstraintEvaluation
