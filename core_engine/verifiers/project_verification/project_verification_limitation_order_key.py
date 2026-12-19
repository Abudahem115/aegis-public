"""Explicit deterministic ordering for ProjectVerificationLimitation."""

from .project_verification_limitation import ProjectVerificationLimitation


def project_verification_limitation_order_key(
    value: ProjectVerificationLimitation,
) -> tuple[str, str, str, str, str, str]:
    """Order uncertainty records without relying on construction order."""

    return (
        value.scope.value,
        value.rule_id,
        value.rule_version,
        value.candidate_id or "",
        value.reason_code,
        value.limitation_id,
    )
