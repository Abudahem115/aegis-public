"""Derive the only valid engine behavior from human decisions."""

from .constants import SCOPE_STATUSES, SECURITY_GROUND_TRUTHS


def derive_expected_behavior(
    security_truth: str,
    scope_status: str,
    *,
    frozen_expected_behavior: str | None = None,
) -> str:
    """Return the expected public verdict without consulting AEGis output.

    A frozen ``inconclusive`` declaration represents an explicitly bounded,
    in-scope abstention. Other frozen values never override the two human
    ground-truth axes.
    """

    if security_truth not in SECURITY_GROUND_TRUTHS:
        raise ValueError(f"Unsupported security ground truth: {security_truth!r}.")
    if scope_status not in SCOPE_STATUSES:
        raise ValueError(f"Unsupported scope status: {scope_status!r}.")
    if frozen_expected_behavior not in {
        None,
        "finding",
        "no_finding",
        "inconclusive",
    }:
        raise ValueError(
            "Unsupported frozen expected behavior: "
            f"{frozen_expected_behavior!r}."
        )
    if scope_status == "out_of_scope":
        return "inconclusive"
    if frozen_expected_behavior == "inconclusive":
        return "inconclusive"
    if security_truth == "vulnerable":
        return "findings_detected"
    return "no_findings_detected"
