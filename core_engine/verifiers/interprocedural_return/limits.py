"""Resource limits for interprocedural return binding layer."""

from typing import Final

MAX_RETURN_SITES_PER_FUNCTION: Final[int] = 500
MAX_RETURN_BINDINGS_PER_PROJECT: Final[int] = 200_000
MAX_RETURN_UNCERTAINTIES_PER_PROJECT: Final[int] = 200_000
MAX_RETURN_REASON_LENGTH: Final[int] = 256
MAX_MODULES_PER_RETURN_MAP: Final[int] = 20_000
