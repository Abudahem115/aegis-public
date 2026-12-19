"""Mutable thread-coordination state for the interactive scan timer."""

from dataclasses import dataclass
from typing import Any

from .scan_phase import ScanPhase


@dataclass(slots=True)
class ScanTimingState:
    """Protect the current phase and completed monotonic durations."""

    lock: Any
    current_phase: ScanPhase | None
    current_phase_started_at: float
    completed_durations: dict[ScanPhase, float]
