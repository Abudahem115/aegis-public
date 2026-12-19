"""Fail-closed contract verification for ProjectVerificationLimitation."""

from .limits import MAX_LIMITATION_DETAIL_LENGTH, MAX_LIMITATION_REASON_CODE_LENGTH
from .project_verification_limitation import ProjectVerificationLimitation
from .project_verification_limitation_id import project_verification_limitation_id
from .project_verification_limitation_scope import ProjectVerificationLimitationScope


def project_verification_limitation_contract_error(
    limitation: ProjectVerificationLimitation,
) -> str | None:
    """Validate ProjectVerificationLimitation invariants."""

    if not isinstance(limitation, ProjectVerificationLimitation):
        return (
            f"Expected ProjectVerificationLimitation, got {type(limitation).__name__}."
        )
    if not isinstance(limitation.scope, ProjectVerificationLimitationScope):
        return (
            "ProjectVerificationLimitation.scope must be a "
            "ProjectVerificationLimitationScope member."
        )
    if not isinstance(limitation.rule_id, str) or not limitation.rule_id:
        return "ProjectVerificationLimitation.rule_id must be a non-empty string."
    if not isinstance(limitation.rule_version, str) or not limitation.rule_version:
        return "ProjectVerificationLimitation.rule_version must be a non-empty string."
    if limitation.candidate_id is not None and (
        not isinstance(limitation.candidate_id, str) or not limitation.candidate_id
    ):
        return (
            "ProjectVerificationLimitation.candidate_id must be None or a "
            "non-empty string."
        )
    if limitation.scope is ProjectVerificationLimitationScope.CANDIDATE and (
        limitation.candidate_id is None
    ):
        return "A CANDIDATE-scoped limitation must carry a candidate_id."
    if limitation.scope is ProjectVerificationLimitationScope.PROJECT and (
        limitation.candidate_id is not None
    ):
        return "A PROJECT-scoped limitation must not carry a candidate_id."
    if (
        not isinstance(limitation.reason_code, str)
        or not limitation.reason_code
        or len(limitation.reason_code) > MAX_LIMITATION_REASON_CODE_LENGTH
    ):
        return "ProjectVerificationLimitation.reason_code must be a bounded, non-empty string."
    if (
        not isinstance(limitation.detail, str)
        or not limitation.detail
        or len(limitation.detail) > MAX_LIMITATION_DETAIL_LENGTH
    ):
        return (
            "ProjectVerificationLimitation.detail must be a bounded, non-empty string."
        )

    expected_id = project_verification_limitation_id(
        limitation.scope,
        limitation.rule_id,
        limitation.rule_version,
        limitation.candidate_id,
        limitation.reason_code,
        limitation.detail,
    )
    if limitation.limitation_id != expected_id:
        return (
            f"ProjectVerificationLimitation.limitation_id mismatch: "
            f"expected '{expected_id}', got '{limitation.limitation_id!r}'."
        )

    return None
