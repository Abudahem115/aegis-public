"""Fail-closed validation for isolated functional-test evidence."""

import math

from .constants import (
    BEHAVIOR_EXAMPLE_RUNNER_ID,
    FUNCTIONAL_TEST_RUNNER_ID,
    MAX_FUNCTIONAL_DETAIL_CHARS,
)
from .functional_test_phase import FunctionalTestPhase
from .functional_test_result import FunctionalTestResult
from .functional_test_status import FunctionalTestStatus


def functional_test_result_contract_error(
    result: FunctionalTestResult,
) -> str | None:
    """Return the first functional-test evidence violation, if any."""

    if not isinstance(result, FunctionalTestResult):
        return "Functional test evidence has the wrong type."
    if not isinstance(result.phase, FunctionalTestPhase):
        return "Functional test phase is unsupported."
    if not isinstance(result.status, FunctionalTestStatus):
        return "Functional test status is unsupported."
    if not isinstance(result.image_reference, str) or not result.image_reference:
        return "Functional test image reference is empty."
    if not isinstance(result.image_id, str):
        return "Functional test image identity is malformed."
    if result.container_exit_code is not None and (
        isinstance(result.container_exit_code, bool)
        or not isinstance(result.container_exit_code, int)
    ):
        return "Functional test container exit code is malformed."
    if not isinstance(result.tests_discovered, bool):
        return "Functional test discovery flag is malformed."
    if result.runner_id not in {
        FUNCTIONAL_TEST_RUNNER_ID,
        BEHAVIOR_EXAMPLE_RUNNER_ID,
    }:
        return "Functional test runner identity is unsupported."
    if (
        isinstance(result.duration_seconds, bool)
        or not isinstance(result.duration_seconds, (float, int))
        or not math.isfinite(result.duration_seconds)
        or result.duration_seconds < 0
    ):
        return "Functional test duration is invalid."
    if (
        not isinstance(result.detail, str)
        or len(result.detail) > MAX_FUNCTIONAL_DETAIL_CHARS
    ):
        return "Functional test detail is malformed or oversized."
    if not isinstance(result.behavior_contract_sha256, str):
        return "Behavior contract digest has the wrong type."
    if result.behavior_contract_sha256 and (
        len(result.behavior_contract_sha256) != 64
        or any(character not in "0123456789abcdef" for character in result.behavior_contract_sha256)
    ):
        return "Behavior contract digest is malformed."
    if (result.runner_id == BEHAVIOR_EXAMPLE_RUNNER_ID) != bool(
        result.behavior_contract_sha256
    ):
        return "Behavior examples require their runner identity and contract digest."
    if result.status is FunctionalTestStatus.PASSED and (
        result.container_exit_code != 0 or not result.tests_discovered
    ):
        return "A passed functional test must own discovered tests and exit zero."
    if result.status is FunctionalTestStatus.FAILED and (
        result.container_exit_code
        not in ({1, 7, 8, 9} if result.behavior_contract_sha256 else {1})
        or not result.tests_discovered
    ):
        return "A failed functional test must own discovered tests and exit one."
    if result.status is FunctionalTestStatus.NOT_RUN and (
        result.container_exit_code not in {None, 5} or result.tests_discovered
    ):
        return "A not-run functional test cannot claim discovered tests."
    if result.status is FunctionalTestStatus.ERROR and result.tests_discovered:
        return "An errored functional test cannot claim completed discovery."
    if result.status is FunctionalTestStatus.ERROR and result.container_exit_code in {
        0,
        1,
        5,
        7,
        8,
        9,
    }:
        return "An errored functional test cannot own a normal runner exit code."
    if result.status in {
        FunctionalTestStatus.PASSED,
        FunctionalTestStatus.FAILED,
    } and not result.image_id.startswith("sha256:"):
        return "Completed functional tests require a content-addressed image identity."
    return None
