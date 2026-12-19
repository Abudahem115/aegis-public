"""Render a live scan timer on an interactive terminal stream."""

from threading import Event
from time import monotonic
from typing import TextIO

from .format_elapsed_time import format_elapsed_time
from .scan_timing_state import ScanTimingState
from .terminal_style import BRIGHT_CYAN, RESET


def render_elapsed_timer(
    stop_event: Event,
    ready_event: Event,
    stream: TextIO,
    timing_state: ScanTimingState,
    started_at: float,
    use_color: bool,
) -> None:
    """Refresh an ASCII activity frame until the scan signals completion."""

    frames = ("|", "/", "-", "\\")
    frame_index = 0
    cyan = BRIGHT_CYAN if use_color else ""
    reset = RESET if use_color else ""
    try:
        while not stop_event.is_set():
            observed_at = monotonic()
            total_elapsed = format_elapsed_time(observed_at - started_at)
            with timing_state.lock:
                phase = timing_state.current_phase
                phase_started_at = timing_state.current_phase_started_at
            phase_label = phase.value.upper() if phase is not None else "STARTING"
            phase_elapsed = format_elapsed_time(
                observed_at - phase_started_at
                if phase is not None
                else observed_at - started_at
            )
            frame = frames[frame_index % len(frames)]
            stream.write(
                f"\r{cyan}[{frame}]{reset} {phase_label:<10} "
                f"{phase_elapsed}  TOTAL {total_elapsed}"
            )
            stream.flush()
            ready_event.set()
            frame_index += 1
            stop_event.wait(0.1)
    except (OSError, ValueError):
        return
    finally:
        ready_event.set()
