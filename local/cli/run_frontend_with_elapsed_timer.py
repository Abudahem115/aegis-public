"""Run the project front end with optional interactive elapsed progress."""

from functools import partial
from threading import Event, Lock, Thread
from time import monotonic
from typing import TextIO

from core_engine.parsers import LanguageId

from .pipeline_stage import PipelineStage
from .record_scan_phase_event import record_scan_phase_event
from .render_elapsed_timer import render_elapsed_timer
from .run_project_frontend import run_project_frontend
from .scan_execution import ScanExecution
from .scan_phase import ScanPhase
from .scan_phase_timing import ScanPhaseTiming
from .scan_timing_state import ScanTimingState


def run_frontend_with_elapsed_timer(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    stream: TextIO,
    enabled: bool,
    use_color: bool,
) -> ScanExecution:
    """Execute the front end while safely presenting TTY-only scan progress."""

    stop_event = Event()
    ready_event = Event()
    started_at = monotonic()
    timing_state = ScanTimingState(
        lock=Lock(),
        current_phase=None,
        current_phase_started_at=started_at,
        completed_durations={},
    )
    timer_thread = None
    if enabled:
        timer_thread = Thread(
            target=render_elapsed_timer,
            args=(
                stop_event,
                ready_event,
                stream,
                timing_state,
                started_at,
                use_color,
            ),
            name="aegis-scan-timer",
            daemon=True,
        )
        timer_thread.start()
        ready_event.wait(timeout=1.0)
    try:
        result = run_project_frontend(
            project_path,
            language_id,
            stop_after,
            partial(record_scan_phase_event, timing_state),
        )
    finally:
        stop_event.set()
        if timer_thread is not None:
            timer_thread.join(timeout=1.0)
            try:
                stream.write("\r" + (" " * 80) + "\r")
                stream.flush()
            except (OSError, ValueError):
                pass

    total_duration_seconds = max(0.0, monotonic() - started_at)
    with timing_state.lock:
        completed_durations = dict(timing_state.completed_durations)
    phase_timings = tuple(
        ScanPhaseTiming(phase, completed_durations[phase])
        for phase in ScanPhase
        if phase in completed_durations
    )
    return ScanExecution(result, phase_timings, total_duration_seconds)
