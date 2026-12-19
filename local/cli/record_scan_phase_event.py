"""Record one synchronous front-end phase boundary for the timer."""

from time import monotonic

from .scan_phase import ScanPhase
from .scan_timing_state import ScanTimingState


def record_scan_phase_event(
    state: ScanTimingState,
    phase: ScanPhase,
    completed: bool,
) -> None:
    """Update timing state when one measured phase starts or completes."""

    observed_at = monotonic()
    with state.lock:
        if completed:
            if state.current_phase is phase:
                state.completed_durations[phase] = max(
                    0.0,
                    observed_at - state.current_phase_started_at,
                )
                state.current_phase = None
            return
        state.current_phase = phase
        state.current_phase_started_at = observed_at
