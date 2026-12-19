"""One verdict on a development candidate, across detection and repair.

The v2 run and the RQ5 candidate audit found the same reason code gating
both: `modeled_surface_without_conclusive_evaluation` accounts for 39 of 45
detection abstentions and also leaves the patched expression uncertifiable.
One verifier mechanism therefore gates two research questions, and a candidate
that moves it should be read on both at once rather than in two reports that
can be quoted selectively.

Nothing here re-scores anything. It composes three existing measurements:
`compare_to_baseline` for detection, `run_boundary_probe` for which boundary
moved, and the RQ5 measurement summary for repair.

One rule dominates all of it. RQ1 -- never returning a confident "no findings"
on a vulnerable sample -- is the claim this project defends. A candidate that
breaks it is a regression no matter what else improved, and this refuses to
report otherwise.
"""

from typing import Any

REGRESSION = "REGRESSION"
PROGRESS = "PROGRESS"
NO_CHANGE = "NO_MEASURED_CHANGE"


def candidate_report(
    *,
    detection: dict[str, Any],
    boundary: dict[str, Any],
    repair: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the combined verdict.

    `detection` is a compare_to_baseline result, `boundary` a
    run_boundary_probe result, and `repair` an optional RQ5
    measurement_summary. Repair is optional because a detection-only candidate
    is a legitimate increment.
    """

    blocking: list[str] = []
    if not detection["primary_claim_held"]:
        blocking.append(
            "RQ1 broke: the candidate returned a confident no-findings verdict "
            "on a vulnerable sample that the baseline did not. Nothing else "
            "outweighs this."
        )
    if boundary["control_regressed"]:
        blocking.append(
            "the boundary control regressed: the one shape the frozen engine "
            "proves is no longer proven."
        )
    if detection["verdict"] == REGRESSION and detection["primary_claim_held"]:
        blocking.append(
            f"detection regressed: {detection['rationale']}"
        )

    moved: list[str] = []
    if detection["verdict"] == "IMPROVEMENT":
        moved.append(f"detection: {detection['rationale']}")
    certification = detection.get("certification")
    if certification and certification["candidate_true_negatives"] > (
        certification["baseline_true_negatives"]
    ):
        moved.append(
            "certification: the candidate confidently cleared "
            f"{certification['candidate_true_negatives']} in-scope safe "
            "sample(s), which the baseline never did"
        )
    if boundary["newly_proven"]:
        moved.append(
            "boundary shapes newly proven: "
            + ", ".join(boundary["newly_proven"])
        )
    repair_summary = _repair(repair)
    if repair_summary and repair_summary["combined_passed"]:
        moved.append(
            f"repair: {repair_summary['combined_passed']} of "
            f"{repair_summary['scored_proposals']} proposals passed all four "
            "axes"
        )

    if blocking:
        verdict = REGRESSION
    elif moved:
        verdict = PROGRESS
    else:
        verdict = NO_CHANGE

    return {
        "verdict": verdict,
        "blocking": blocking,
        "moved": moved,
        "detection": {
            "verdict": detection["verdict"],
            "primary_claim_held": detection["primary_claim_held"],
            "deltas": detection["deltas"],
        },
        "boundary": {
            "control_regressed": boundary["control_regressed"],
            "newly_proven": boundary["newly_proven"],
        },
        "certification": certification,
        "repair": repair_summary,
        "reading": _reading(verdict, blocking, moved),
        "caveats": [
            "The boundary probe is a development diagnostic, never evidence.",
            "Detection deltas are point estimates over one fixed corpus; the "
            "intervals are marginal and uncorrected, so this is a described "
            "difference, not a hypothesis test.",
            "A repair passing its declared policy domain is not evidence of "
            "general function preservation.",
            "The baseline never certified an in-scope safe sample, so its zero "
            "false assurance could not be violated. Recovering recall without "
            "recovering certification is half the fix.",
        ],
    }


def _repair(summary: dict[str, Any] | None) -> dict[str, Any] | None:
    if summary is None:
        return None
    axes = summary["axes"]
    return {
        "scored_proposals": summary["scored_proposals"],
        "combined_passed": axes["combined"]["passed"],
        "static_security_passed": axes["static_security"]["passed"],
        "functional_passed": axes["functional"]["passed"],
        "integration_passed": axes["integration"]["passed"],
        "zero_proposal_samples": summary["zero_proposal_samples"],
        "note": (
            "combined is conjunctive: static security and dynamic security and "
            "function and integration. A security-only pass is not a repair."
        ),
    }


def _reading(verdict: str, blocking: list[str], moved: list[str]) -> str:
    if verdict == REGRESSION:
        return "Do not promote this candidate. " + " ".join(blocking)
    if verdict == PROGRESS:
        return (
            "The candidate moved something without breaking RQ1 or the "
            "control: " + "; ".join(moved) + ". Confirm against the frozen "
            "corpus before any published claim."
        )
    return (
        "Nothing measurable moved, and nothing broke. This is a neutral "
        "result, not a failure."
    )
