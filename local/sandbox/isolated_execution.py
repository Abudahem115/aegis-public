"""Immutable result returned by the isolated local worker."""

from dataclasses import dataclass
from typing import Any

from local.cli.scan_phase_timing import ScanPhaseTiming


@dataclass(frozen=True, slots=True)
class IsolatedExecution:
    """Carry a report and bounded timing facts across the process boundary."""

    report: dict[str, Any]
    phase_timings: tuple[ScanPhaseTiming, ...]
    total_duration_seconds: float
    # None means the measurement was unavailable, never that zero bytes were
    # used. Callers must not coerce it to 0.
    peak_memory_bytes: int | None = None
