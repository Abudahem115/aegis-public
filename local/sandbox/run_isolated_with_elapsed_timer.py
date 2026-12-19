"""Run an isolated scan while presenting a TTY-only elapsed timer."""

from collections.abc import Callable
from threading import Event, Thread
from time import monotonic
from typing import TextIO

from core_engine.parsers import LanguageId
from local.cli.pipeline_stage import PipelineStage

from .isolated_execution import IsolatedExecution
from .render_isolated_timer import render_isolated_timer
from .run_isolated_frontend import run_isolated_frontend


def run_isolated_with_elapsed_timer(
    project_path: str,
    language_id: LanguageId,
    stop_after: PipelineStage,
    command: str,
    detail_limit: int,
    stream: TextIO,
    use_color: bool,
    execution_runner: Callable[
        [str, LanguageId, PipelineStage, str, int], IsolatedExecution
    ] = run_isolated_frontend,
) -> IsolatedExecution:
    """Keep the controller responsive while the bounded worker is active."""

    stop_event = Event()
    ready_event = Event()
    started_at = monotonic()
    timer_thread = Thread(
        target=render_isolated_timer,
        args=(stop_event, ready_event, stream, started_at, use_color),
        name="aegis-isolated-scan-timer",
        daemon=True,
    )
    timer_thread.start()
    ready_event.wait(timeout=1.0)
    try:
        return execution_runner(
            project_path,
            language_id,
            stop_after,
            command,
            detail_limit,
        )
    finally:
        stop_event.set()
        timer_thread.join(timeout=1.0)
        try:
            stream.write("\r" + (" " * 80) + "\r")
            stream.flush()
        except (OSError, ValueError):
            pass
