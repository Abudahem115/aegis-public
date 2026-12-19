"""Detect and enable safe ANSI color for one output stream."""

import os
from typing import TextIO


def terminal_supports_color(color_mode: str, stream: TextIO) -> bool:
    """Respect explicit policy, NO_COLOR, TTY state, and Windows VT support."""

    if color_mode == "never":
        return False
    if color_mode not in {"auto", "always"}:
        raise ValueError(f"Unsupported color mode: {color_mode!r}")
    force_color = color_mode == "always"
    if not force_color and (
        "NO_COLOR" in os.environ or os.environ.get("TERM", "").casefold() == "dumb"
    ):
        return False
    if not stream.isatty():
        return force_color
    if os.name != "nt":
        return True

    try:
        import ctypes
        import msvcrt

        handle = msvcrt.get_osfhandle(stream.fileno())
        console_mode = ctypes.c_uint()
        kernel32 = ctypes.windll.kernel32
        if kernel32.GetConsoleMode(handle, ctypes.byref(console_mode)) == 0:
            return False
        enable_virtual_terminal_processing = 0x0004
        return bool(
            kernel32.SetConsoleMode(
                handle,
                console_mode.value | enable_virtual_terminal_processing,
            )
        )
    except (AttributeError, OSError, ValueError):
        return force_color
