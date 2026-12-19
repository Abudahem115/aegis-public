"""Convert outcome-only Docker evidence with explicit identity validation."""

from typing import Any

from local.benchmark.redact_filesystem_paths import redact_filesystem_paths
from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_result_contract_error import (
    functional_test_result_contract_error,
)
from local.patching.functional_test_status import FunctionalTestStatus


def functional_result_record(
    result: FunctionalTestResult, image: str, phase: FunctionalTestPhase
) -> dict[str, Any]:
    """Never reinterpret timeout, no tests, or a wrong image as a test outcome."""
    error = functional_test_result_contract_error(result)
    if (
        error is not None
        or result.phase is not phase
        or result.image_reference != image
    ):
        raise ValueError("Invalid or unrelated Docker test evidence.")
    if (
        result.status in {FunctionalTestStatus.PASSED, FunctionalTestStatus.FAILED}
        and result.image_id != image
    ):
        raise ValueError("Docker ran a different image.")
    return {
        "status": result.status.value,
        "phase": result.phase.value,
        "image_reference": result.image_reference,
        "image_id": result.image_id,
        "runner_id": result.runner_id,
        "container_exit_code": result.container_exit_code,
        "tests_discovered": result.tests_discovered,
        "duration_seconds": result.duration_seconds,
        "detail": redact_filesystem_paths(result.detail),
    }
