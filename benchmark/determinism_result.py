"""RQ4: repeat one sample and decide determinism from semantic hashes."""

from dataclasses import dataclass

from .observation import Observation

DETERMINISM_RUN_COUNT = 5


@dataclass(frozen=True, slots=True)
class DeterminismResult:
    """Whether every run agreed, and what differed when they did not."""

    sample_id: str
    run_count: int
    analysis_hashes: tuple[str, ...]
    raw_hashes: tuple[str, ...]
    deterministic: bool
    tool_failure_count: int


def determinism_result(
    sample_id: str, observations: list[Observation]
) -> DeterminismResult:
    """Return the RQ4 verdict for one sample.

    A sample passes only when every run produced the same semantic hash. Raw
    byte hashes are recorded but never decide the verdict, because
    presentation provenance legitimately differs between identical runs. A
    tool failure makes the sample non-deterministic rather than being dropped:
    silently excluding failed runs would let an unstable sample look stable.
    """

    analysis = tuple(
        observation.analysis_sha256 or "" for observation in observations
    )
    raw = tuple(observation.raw_report_sha256 for observation in observations)
    failures = sum(
        1 for observation in observations if observation.analysis_sha256 is None
    )
    agreed = bool(observations) and len(set(analysis)) == 1 and failures == 0
    return DeterminismResult(
        sample_id=sample_id,
        run_count=len(observations),
        analysis_hashes=analysis,
        raw_hashes=raw,
        deterministic=agreed,
        tool_failure_count=failures,
    )
