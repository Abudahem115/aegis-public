"""Construct bounded functional-test evidence from one container outcome."""

from core_engine.exceptions import PatchApplicationDeniedError

from .constants import FUNCTIONAL_TEST_RUNNER_ID, MAX_FUNCTIONAL_DETAIL_CHARS
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result import FunctionalTestResult
from .functional_test_result_contract_error import (
    functional_test_result_contract_error,
)
from .functional_test_status import FunctionalTestStatus


def create_functional_test_result(
    phase: FunctionalTestPhase,
    status: FunctionalTestStatus,
    image_reference: str,
    image_id: str,
    container_exit_code: int | None,
    tests_discovered: bool,
    duration_seconds: float,
    detail: str,
    behavior_contract_sha256: str = "",
    runner_id: str = FUNCTIONAL_TEST_RUNNER_ID,
) -> FunctionalTestResult:
    """Normalize, construct, and validate one local functional-test result."""

    normalized_detail = " ".join(detail.split())[:MAX_FUNCTIONAL_DETAIL_CHARS]
    result = FunctionalTestResult(
        phase=phase,
        status=status,
        image_reference=image_reference,
        image_id=image_id,
        runner_id=runner_id,
        container_exit_code=container_exit_code,
        tests_discovered=tests_discovered,
        duration_seconds=max(0.0, duration_seconds),
        detail=normalized_detail,
        behavior_contract_sha256=behavior_contract_sha256,
    )
    contract_error = functional_test_result_contract_error(result)
    if contract_error is not None:
        raise PatchApplicationDeniedError(
            "Functional test evidence failed its local contract.",
            contract_error,
        )
    return result
