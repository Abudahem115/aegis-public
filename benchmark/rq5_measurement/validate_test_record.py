"""Revalidate serialized Docker outcomes independently of their producer."""

from typing import Any

from local.patching.functional_test_phase import FunctionalTestPhase
from local.patching.functional_test_result import FunctionalTestResult
from local.patching.functional_test_status import FunctionalTestStatus

from .functional_result_record import functional_result_record


def validate_test_record(
    record: dict[str, Any], image: str, phase: FunctionalTestPhase
) -> None:
    """Validate the same contract on retained JSON and live runner output."""
    result = FunctionalTestResult(
        phase=FunctionalTestPhase(record["phase"]),
        status=FunctionalTestStatus(record["status"]),
        image_reference=record["image_reference"],
        image_id=record["image_id"],
        runner_id=record["runner_id"],
        container_exit_code=record["container_exit_code"],
        tests_discovered=record["tests_discovered"],
        duration_seconds=record["duration_seconds"],
        detail=record["detail"],
    )
    functional_result_record(result, image, phase)
