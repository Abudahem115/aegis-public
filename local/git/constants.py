"""Hard limits for the local Git change-capture boundary."""

from typing import Final

GIT_STATUS_TIMEOUT_SECONDS: Final[float] = 30.0
MAX_GIT_STATUS_OUTPUT_BYTES: Final[int] = 4_194_304
MAX_CHANGED_PATHS: Final[int] = 20_000
MAX_GIT_ERROR_DETAIL_CHARS: Final[int] = 4_096
