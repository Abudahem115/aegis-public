"""One explicit project-level or candidate-level verification uncertainty record."""

from dataclasses import dataclass

from .project_verification_limitation_scope import ProjectVerificationLimitationScope


@dataclass(frozen=True, slots=True)
class ProjectVerificationLimitation:
    """Name one genuine source of uncertainty, never a confident exclusion."""

    limitation_id: str
    scope: ProjectVerificationLimitationScope
    rule_id: str
    rule_version: str
    candidate_id: str | None
    reason_code: str
    detail: str
