"""Normalize a supported path input."""

import os

from .path_types import PathInput


def _coerce_path(value: PathInput, parameter_name: str) -> str:
    """Return a non-empty text path and reject ambiguous bytes paths."""
    try:
        path = os.fspath(value)
    except TypeError as err:
        raise TypeError(
            f"{parameter_name} must be a string or os.PathLike[str]."
        ) from err

    if not isinstance(path, str) or not path:
        raise ValueError(f"{parameter_name} must be a non-empty text path.")
    if "\x00" in path:
        raise ValueError(f"{parameter_name} must not contain a NUL character.")
    return path
