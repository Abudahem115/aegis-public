"""Check retained identities, inventories, baselines and recomputed joint scores."""

import hashlib
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256
from local.patching.functional_test_phase import FunctionalTestPhase

from .measurement_summary import measurement_summary
from .validate_test_record import validate_test_record


def validate_measurement_results(
    manifest: dict[str, Any], controls: dict[str, Any], report: dict[str, Any]
) -> None:
    """Reject edited score fields, missing samples and unexecuted passing claims."""
    payload = {
        key: value for key, value in report.items() if key != "result_payload_sha256"
    }
    if (
        canonical_json_sha256(payload) != report.get("result_payload_sha256")
        or report.get("manifest_payload_sha256") != manifest["manifest_payload_sha256"]
        or report.get("controls_payload_sha256") != controls["result_payload_sha256"]
    ):
        raise ValueError("Measurement identity is invalid.")
    if (
        report.get("write_performed") is not False
        or report.get("academic_benchmark_closed") is not False
        or report.get("human_sample_review") != "NOT_RECORDED"
        or report.get("final_patch_write_authorized") is not False
        or report.get("analysis_isolation") != manifest["analysis_isolation"]
    ):
        raise ValueError("Measurement claims an unauthorized write or review.")
    samples = report["samples"]
    if [sample["sample_id"] for sample in samples] != manifest["sample_ids"]:
        raise ValueError("Measurement sample inventory is incomplete or duplicated.")
    for sample in samples:
        if sample["status"] == "preview_error":
            if sample["proposals"] or sample["baseline_tests"]:
                raise ValueError("Failed preview cannot own measured proposals.")
            continue
        if set(sample["baseline_tests"]) != {"functional", "integration"}:
            raise ValueError("Both unchanged baseline axes are required.")
        for result in sample["baseline_tests"].values():
            validate_test_record(
                result, manifest["functional_test_image"], FunctionalTestPhase.BASELINE
            )
        valid = all(
            result["status"] == "passed" for result in sample["baseline_tests"].values()
        )
        if sample["status"] != ("evaluated" if valid else "invalid_baseline"):
            raise ValueError("Sample disposition contradicts its baseline.")
        ids: set[str] = set()
        if len(sample["proposals"]) != sample["produced_proposal_count"]:
            raise ValueError("Produced proposals were omitted.")
        for record in sample["proposals"]:
            proposal = record["proposal"]
            if proposal["proposal_id"] in ids or record["baseline_valid"] is not valid:
                raise ValueError("Proposal is duplicated or has a forged baseline.")
            ids.add(proposal["proposal_id"])
            if (
                hashlib.sha256(record["patched_source"].encode("utf-8")).hexdigest()
                != proposal["after_sha256"]
            ):
                raise ValueError(
                    "Retained patched source differs from the engine result."
                )
            if set(record["tests"]) != (
                {"functional", "integration", "security"} if valid else set()
            ) or record["status"] != ("evaluated" if valid else "invalid_baseline"):
                raise ValueError("Proposal test axes are missing or improperly scored.")
            for result in record["tests"].values():
                validate_test_record(
                    result,
                    manifest["functional_test_image"],
                    FunctionalTestPhase.PATCHED,
                )
    expected = measurement_summary(samples)
    if canonical_json_sha256(report["summary"]) != canonical_json_sha256(expected):
        raise ValueError("Retained metrics differ from recomputed scores.")
    complete = not (
        expected["invalid_or_unmeasured_samples"]
        or expected["deferred_findings"]
        or expected["test_tool_errors"]
    )
    if report["status"] != (
        "DEVELOPMENT_MEASUREMENT_COMPLETE"
        if complete
        else "DEVELOPMENT_MEASUREMENT_INCOMPLETE"
    ):
        raise ValueError(
            "Completion claim contradicts missing or failed execution evidence."
        )
