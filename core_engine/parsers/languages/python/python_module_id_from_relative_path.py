"""Derive safe Python import identities from explicit relative paths."""

import keyword
from unicodedata import normalize

from ....exceptions import InvalidProjectModuleError


def python_module_id_from_relative_path(relative_path: str) -> str:
    """Convert an import-root-relative ``.py`` path to a dotted module ID."""

    if not isinstance(relative_path, str):
        raise TypeError("relative_path must be a string")
    normalized = relative_path.replace("\\", "/")
    if (
        not normalized
        or "\x00" in normalized
        or normalized.startswith("/")
        or normalized.startswith("//")
        or (len(normalized) >= 2 and normalized[1] == ":")
    ):
        raise InvalidProjectModuleError(
            "Invalid Python source path for module identity.",
            f"Expected an import-root-relative path, got {relative_path!r}.",
        )
    path_parts = normalized.split("/")
    if any(part in {"", ".", ".."} for part in path_parts):
        raise InvalidProjectModuleError(
            "Invalid Python source path segments.",
            f"Path cannot contain empty, current, or parent segments: {relative_path!r}.",
        )
    filename = path_parts[-1]
    if not filename.casefold().endswith(".py") or filename.casefold() == ".py":
        raise InvalidProjectModuleError(
            "Python module path must end with .py.",
            f"Got {relative_path!r}.",
        )
    path_parts[-1] = filename[:-3]
    path_parts = [normalize("NFKC", part) for part in path_parts]
    if path_parts[-1].casefold() == "__init__":
        path_parts.pop()
    if not path_parts:
        raise InvalidProjectModuleError(
            "Import-root __init__.py has no stable module identity.",
            "Use a project-relative import root that includes the package directory.",
        )
    if any(not part.isidentifier() or keyword.iskeyword(part) for part in path_parts):
        raise InvalidProjectModuleError(
            "Invalid Python project module identity.",
            f"Every path segment must be a non-keyword identifier: {relative_path!r}.",
        )
    return ".".join(path_parts)
