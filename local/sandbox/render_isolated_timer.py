"""Render one transient elapsed timer for an isolated scan."""

from threading import Event
from time import monotonic
from typing import TextIO

from local.cli.format_elapsed_time import format_elapsed_time
from local.cli.terminal_style import BOLD, BRIGHT_CYAN, DIM, RESET


def render_isolated_timer(
    stop_event: Event,
    ready_event: Event,
    stream: TextIO,
    started_at: float,
    use_color: bool,
) -> None:
    """Refresh a bounded worker timer until the controller signals completion."""

    bold = BOLD if use_color else ""
    cyan = BRIGHT_CYAN if use_color else ""
    dim = DIM if use_color else ""
    reset = RESET if use_color else ""
    ready_event.set()
    while not stop_event.wait(0.08):
        elapsed = format_elapsed_time(max(0.0, monotonic() - started_at))
        try:
            stream.write(
                f"\r{bold}{cyan}[RUN]{reset} STARTING ISOLATED ANALYSIS "
                f"{dim}{elapsed}{reset}"
            )
            stream.flush()
        except (OSError, ValueError):
            return
