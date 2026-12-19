"""Serialize one ProjectVerificationLimitation: a named source of uncertainty."""

from typing import Any

from core_engine.verifiers.project_verification import ProjectVerificationLimitation

from .bounded_evidence_text import bounded_evidence_text


def limitation_evidence(
    limitation: ProjectVerificationLimitation,
) -> dict[str, Any]:
    """Return the limitation's scope, reason code, and bounded detail."""

    return {
        "limitation_id": limitation.limitation_id,
        "scope": limitation.scope.value,
        "rule_id": limitation.rule_id,
        "rule_version": limitation.rule_version,
        "candidate_id": limitation.candidate_id,
        "reason_code": limitation.reason_code,
        "detail": bounded_evidence_text(limitation.detail),
    }
