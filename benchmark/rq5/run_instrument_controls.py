"""Run only draft test-sensitivity controls in the existing Docker sandbox."""

from collections.abc import Callable
from pathlib import Path
from typing import Any

from benchmark.canonical_json_sha256 import canonical_json_sha256
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_result_contract_error import (
    functional_test_result_contract_error,
)
from local.patching.functional_test_status import FunctionalTestStatus
from local.patching.run_docker_functional_test import run_docker_functional_test

from .validate_instrument_draft import validate_instrument_draft


def run_instrument_controls(
    repository_root: Path,
    draft: dict[str, Any],
    functional_test_runner: Callable[
        ..., FunctionalTestResult
    ] = run_docker_functional_test,
) -> dict[str, Any]:
    """Require a passing baseline and failing mutants; never score a repair.

    A timeout, unavailable image, missing tests or other tool error does not
    count as a detected mutant. Source and instrument hashes are checked before
    and after each container call. Existing source files are never patched.
    """

    validate_instrument_draft(repository_root, draft)
    image = str(draft["functional_test_image"])
    records: list[dict[str, Any]] = []
    baseline_ok: dict[str, bool] = {}
    for sample in draft["samples"]:
        sample_id = str(sample["sample_id"])
        root = repository_root / "benchmark/datasets/rq5-patch-v2" / sample_id
        variants = [
            {"control_id": "baseline", "expected_status": "passed"},
            *sample["controls"],
        ]
        for control in variants:
            control_id = str(control["control_id"])
            if control_id != "baseline" and not baseline_ok[sample_id]:
                records.append(
                    {
                        "sample_id": sample_id,
                        "control_id": control_id,
                        "expected_status": control["expected_status"],
                        "observed_status": "not_run",
                        "expectation_met": False,
                        "reason": "Baseline did not pass; test sensitivity cannot be evaluated.",
                    }
                )
                continue
            validate_instrument_draft(repository_root, draft)
            phase = (
                FunctionalTestPhase.BASELINE
                if control_id == "baseline"
                else FunctionalTestPhase.PATCHED
            )
            if control_id == "baseline":
                result = functional_test_runner(phase, str(root), image)
            else:
                result = functional_test_runner(
                    phase,
                    str(root),
                    image,
                    control["relative_path"],
                    control["replacement_source"].encode("utf-8"),
                )
            validate_instrument_draft(repository_root, draft)
            error = functional_test_result_contract_error(result)
            if error is not None:
                raise ValueError(f"Invalid functional-test evidence: {error}")
            if result.phase is not phase or result.image_reference != image:
                raise ValueError(
                    "Functional-test evidence belongs to another phase or image."
                )
            if (
                result.status
                in {FunctionalTestStatus.PASSED, FunctionalTestStatus.FAILED}
                and result.image_id != image
            ):
                raise ValueError(
                    "The actual functional-test image differs from the pinned image."
                )
            matched = result.status.value == control["expected_status"]
            if control_id == "baseline":
                baseline_ok[sample_id] = matched
            records.append(
                {
                    "sample_id": sample_id,
                    "control_id": control_id,
                    "expected_status": control["expected_status"],
                    "observed_status": result.status.value,
                    "expectation_met": matched,
                    "container_exit_code": result.container_exit_code,
                    "image_id": result.image_id,
                    "runner_id": result.runner_id,
                    "tests_discovered": result.tests_discovered,
                    "duration_seconds": result.duration_seconds,
                }
            )
    ready = len(records) == 12 and all(item["expectation_met"] for item in records)
    report: dict[str, Any] = {
        "schema_version": "aegis.rq5-test-instrument-controls/2.0.0",
        "status": "CONTROLS_PASSED_NOT_SCORED" if ready else "CONTROLS_NOT_PASSED",
        "draft_payload_sha256": draft["draft_payload_sha256"],
        "functional_test_image": image,
        "records": records,
        "instrument_controls_satisfied": ready,
        "security_evaluated": False,
        "repair_success_measured": False,
        "human_sample_review": "NOT_RECORDED",
        "final_patch_write_authorized": False,
        "claim_boundary": draft["claim_boundary"],
    }
    report["result_payload_sha256"] = canonical_json_sha256(report)
    return report
