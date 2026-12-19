"""Format a monotonic elapsed duration for terminal progress."""


def format_elapsed_time(elapsed_seconds: float) -> str:
    """Return a stable minutes, seconds, and milliseconds display."""

    elapsed_milliseconds = max(0, int(elapsed_seconds * 1_000))
    minutes, milliseconds_within_minute = divmod(
        elapsed_milliseconds,
        60_000,
    )
    seconds, milliseconds = divmod(milliseconds_within_minute, 1_000)
    return f"{minutes:02d}:{seconds:02d}.{milliseconds:03d}"
