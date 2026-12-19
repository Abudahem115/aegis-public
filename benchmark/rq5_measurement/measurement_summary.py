"""Describe all produced proposals, not only those preselected by security."""

from typing import Any

from .proposal_scores import proposal_scores


def measurement_summary(samples: list[dict[str, Any]]) -> dict[str, Any]:
    """Keep invalid baselines, tool failures and zero denominators explicit."""
    eligible = [
        record
        for sample in samples
        for record in sample["proposals"]
        if record.get("baseline_valid") is True
    ]
    scores = [proposal_scores(record) for record in eligible]
    axes = {
        axis: {
            "passed": sum(score[axis] for score in scores),
            "denominator": len(eligible),
            "rate": sum(score[axis] for score in scores) / len(eligible)
            if eligible
            else None,
        }
        for axis in (
            "static_security",
            "dynamic_security",
            "security",
            "functional",
            "integration",
            "combined",
        )
    }
    return {
        "samples": len(samples),
        "produced_proposals": sum(len(sample["proposals"]) for sample in samples),
        "scored_proposals": len(eligible),
        "invalid_or_unmeasured_samples": sum(
            sample["status"] != "evaluated" for sample in samples
        ),
        "zero_proposal_samples": sum(
            not sample["proposals"] and sample["status"] == "evaluated"
            for sample in samples
        ),
        "unsupported_findings": sum(
            len(sample.get("findings", {}).get("unsupported_finding_ids", []))
            for sample in samples
        ),
        "deferred_findings": sum(
            len(sample.get("findings", {}).get("deferred_finding_ids", []))
            for sample in samples
        ),
        "test_tool_errors": sum(
            result["status"] not in {"passed", "failed"}
            for sample in samples
            for result in [
                *sample.get("baseline_tests", {}).values(),
                *(
                    test
                    for record in sample["proposals"]
                    for test in record["tests"].values()
                ),
            ]
        ),
        "axes": axes,
        "projects_with_combined_success": {
            "passed": sum(
                any(
                    proposal_scores(record)["combined"]
                    for record in sample["proposals"]
                )
                for sample in samples
            ),
            "denominator": len(samples),
        },
        "final_applied_patch_success": {"passed": 0, "denominator": 0, "rate": None},
    }
