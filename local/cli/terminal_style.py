"""ANSI styles used by the human-readable terminal interface."""

from typing import Final

RESET: Final[str] = "\x1b[0m"
BOLD: Final[str] = "\x1b[1m"
DIM: Final[str] = "\x1b[2m"
BRIGHT_BLUE: Final[str] = "\x1b[94m"
BRIGHT_MAGENTA: Final[str] = "\x1b[95m"
BRIGHT_CYAN: Final[str] = "\x1b[96m"
BRIGHT_WHITE: Final[str] = "\x1b[97m"
GREEN: Final[str] = "\x1b[92m"
YELLOW: Final[str] = "\x1b[93m"
RED: Final[str] = "\x1b[91m"
