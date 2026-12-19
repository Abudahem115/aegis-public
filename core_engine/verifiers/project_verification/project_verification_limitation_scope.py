"""Scope of one project-level verification uncertainty record."""

from enum import StrEnum


class ProjectVerificationLimitationScope(StrEnum):
    """Whether one limitation applies to the whole run or one candidate."""

    PROJECT = "project"
    CANDIDATE = "candidate"
