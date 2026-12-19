"""Immutable evidence from one isolated application test run."""

from dataclasses import dataclass

from .functional_test_phase import FunctionalTestPhase
from .functional_test_status import FunctionalTestStatus


@dataclass(frozen=True, slots=True)
class FunctionalTestResult:
    """Record bounded Docker/unittest evidence without project-controlled output."""

    phase: FunctionalTestPhase
    status: FunctionalTestStatus
    image_reference: str
    image_id: str
    runner_id: str
    container_exit_code: int | None
    tests_discovered: bool
    duration_seconds: float
    detail: str
    behavior_contract_sha256: str = ""
