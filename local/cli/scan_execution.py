"""Immutable result of one interactively timed front-end execution."""

from dataclasses import dataclass

from .frontend_result import FrontendResult
from .scan_phase_timing import ScanPhaseTiming


@dataclass(frozen=True, slots=True)
class ScanExecution:
    """Carry structural results and presentation-only elapsed measurements."""

    frontend_result: FrontendResult
    phase_timings: tuple[ScanPhaseTiming, ...]
    total_duration_seconds: float
