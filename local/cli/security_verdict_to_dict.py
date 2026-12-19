"""Pure serialization of a SecurityVerdict into report-embeddable data."""

from typing import Any

from .security_verdict import SecurityVerdict


def security_verdict_to_dict(verdict: SecurityVerdict) -> dict[str, Any]:
    """Return deterministic presentation data for one SecurityVerdict."""

    return {
        "security_verdict": verdict.status.value,
        "reason": verdict.reason,
        "finding_count": verdict.finding_count,
        "completeness": (
            verdict.completeness.value if verdict.completeness is not None else None
        ),
        "execution_status": (
            verdict.execution_status.value
            if verdict.execution_status is not None
            else None
        ),
        "limitation_count": verdict.limitation_count,
    }
