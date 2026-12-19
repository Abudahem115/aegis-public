"""Validate a constructed Observation before it is recorded anywhere."""

from .observation import Observation
from .outcome import ObservedOutcome

_HEX64 = 64
_EXPECTED_EXIT_CODE = {
    ObservedOutcome.FINDINGS_DETECTED.value: 1,
    ObservedOutcome.NO_FINDINGS_DETECTED.value: 0,
    ObservedOutcome.INCONCLUSIVE.value: 6,
}


class ObservationValidationError(Exception):
    """Raised when an observation is internally inconsistent."""


def validate_observation(observation: Observation) -> None:
    """Raise ObservationValidationError listing every inconsistency."""

    problems: list[str] = []
    if not observation.sample_id:
        problems.append("sample_id is empty")
    if observation.run_index < 1:
        problems.append("run_index must start at 1")
    if not _is_sha256(observation.engine_content_sha256):
        problems.append("engine_content_sha256 is not a sha256 digest")
    if not _is_sha256(observation.raw_report_sha256):
        problems.append("raw_report_sha256 is not a sha256 digest")
    if observation.controller_wall_seconds < 0:
        problems.append("controller_wall_seconds is negative")

    failed = observation.observed_project_outcome == "tool_failure"
    if failed:
        # A failure must not carry an analysis hash: that hash is the
        # determinism evidence, and a failed run has none to offer.
        if observation.analysis_sha256 is not None:
            problems.append("a tool failure must not carry an analysis hash")
        if observation.tool_failure_detail is None:
            problems.append("a tool failure must record why it failed")
    else:
        if observation.analysis_sha256 is None or not _is_sha256(
            observation.analysis_sha256
        ):
            problems.append("a successful run must carry an analysis hash")
        if (
            isinstance(observation.finding_count, bool)
            or not isinstance(observation.finding_count, int)
            or observation.finding_count < 0
        ):
            problems.append(
                "a successful run must record a non-negative integer finding count"
            )
        if (
            isinstance(observation.limitation_count, bool)
            or not isinstance(observation.limitation_count, int)
            or observation.limitation_count < 0
        ):
            problems.append(
                "a successful run must record a non-negative limitation count"
            )
        expected_exit = _EXPECTED_EXIT_CODE.get(
            observation.observed_project_outcome
        )
        if expected_exit is None:
            problems.append("a successful run has an unknown project outcome")
        elif observation.aegis_exit_code != expected_exit:
            problems.append(
                "aegis_exit_code contradicts the recorded project outcome"
            )
        if observation.tool_failure_detail is not None:
            problems.append("a successful run must not record a failure detail")

    if problems:
        raise ObservationValidationError(
            f"Observation {observation.sample_id} run {observation.run_index} "
            "is inconsistent: " + "; ".join(problems)
        )


def _is_sha256(value: str) -> bool:
    return len(value) == _HEX64 and all(
        character in "0123456789abcdef" for character in value
    )
