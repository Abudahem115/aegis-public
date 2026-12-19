"""Immutable elapsed duration for one completed scan phase."""

from dataclasses import dataclass

from .scan_phase import ScanPhase


@dataclass(frozen=True, slots=True)
class ScanPhaseTiming:
    """Pair one measured front-end phase with its monotonic duration."""

    phase: ScanPhase
    duration_seconds: float
