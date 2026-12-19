"""Deterministic, fail-closed discovery inside a project boundary."""

from __future__ import annotations

import os
import stat
from collections.abc import Collection

from ..exceptions import (
    InvalidFileTypeError,
    InvalidTargetDirectoryError,
    PathTraversalError,
    ProjectDiscoveryError,
    ProjectDiscoveryLimitError,
)
from ._coerce_path import _coerce_path
from ._directory_entry_sort_key import _directory_entry_sort_key
from ._normalize_excluded_dirs import _normalize_excluded_dirs
from ._normalize_extensions import _normalize_extensions
from ._path_sort_key import _path_sort_key
from ._validate_discovery_limits import _validate_discovery_limits
from .constants import (
    EXCLUDED_DIRS,
    EXCLUDED_EXTENSIONS,
    MAX_DISCOVERED_BYTES,
    MAX_DISCOVERED_FILES,
    MAX_DISCOVERY_ENTRIES,
)
from .is_path_within_root import is_path_within_root
from .path_types import PathInput

__all__ = ["EXCLUDED_DIRS", "EXCLUDED_EXTENSIONS", "discover_project_files"]


def discover_project_files(
    target_dir: PathInput,
    allowed_extensions: tuple[str, ...] | None = None,
    *,
    excluded_dirs: Collection[str] | None = None,
    max_files: int = MAX_DISCOVERED_FILES,
    max_entries: int = MAX_DISCOVERY_ENTRIES,
    max_total_bytes: int = MAX_DISCOVERED_BYTES,
) -> list[str]:
    """Return a stable list of regular in-root files or fail the whole scan."""
    root_input = _coerce_path(target_dir, "target_dir")
    normalized_extensions = _normalize_extensions(allowed_extensions)
    excluded = _normalize_excluded_dirs(excluded_dirs)
    _validate_discovery_limits(max_files, max_entries, max_total_bytes)

    if not os.path.isdir(root_input):
        raise InvalidTargetDirectoryError(
            message="Target path is not a valid, existing directory.",
            details=f"target_dir={root_input!r}",
        )
    real_root = os.path.realpath(root_input)

    discovered: set[str] = set()
    inspected_entries = 0
    discovered_bytes = 0
    try:
        pending_directories = [real_root]
        while pending_directories:
            current_root = pending_directories.pop()
            canonical_current_root = os.path.realpath(current_root)
            if not is_path_within_root(canonical_current_root, real_root):
                raise PathTraversalError(
                    message="Traversal entered a directory outside the project root.",
                    details=f"Path: {current_root}",
                )
            try:
                current_stat = os.stat(current_root, follow_symlinks=False)
            except OSError as err:
                raise ProjectDiscoveryError(
                    message="Traversed directory could not be inspected safely.",
                    details=f"Path: {current_root} | {err}",
                ) from err
            if not stat.S_ISDIR(current_stat.st_mode):
                raise ProjectDiscoveryError(
                    message="Traversed path changed into a non-directory object.",
                    details=f"Path: {current_root}",
                )
            entries: list[os.DirEntry[str]] = []
            try:
                with os.scandir(current_root) as iterator:
                    for entry in iterator:
                        inspected_entries += 1
                        if inspected_entries > max_entries:
                            raise ProjectDiscoveryLimitError(
                                message="Project discovery entry budget exceeded.",
                                details=(
                                    f"Limit: {max_entries}; next path: {entry.path}"
                                ),
                            )
                        entries.append(entry)
            except ProjectDiscoveryLimitError:
                raise
            except OSError as err:
                raise ProjectDiscoveryError(
                    message="Project directory could not be enumerated safely.",
                    details=f"Path: {current_root} | {err}",
                ) from err
            entries.sort(key=_directory_entry_sort_key)
            child_directories: list[str] = []
            for entry in entries:
                entry_path = entry.path
                is_junction_method = getattr(os.path, "isjunction", None)
                is_junction = (
                    bool(is_junction_method(entry_path))
                    if is_junction_method
                    else False
                )
                is_symlink = entry.is_symlink()
                is_directory = entry.is_dir(follow_symlinks=False)
                is_linked_directory = (is_symlink or is_junction) and entry.is_dir(
                    follow_symlinks=True
                )
                if is_directory or is_linked_directory:
                    if entry.name.casefold() in excluded:
                        continue
                    if is_symlink or is_junction:
                        if not is_path_within_root(entry_path, real_root):
                            raise PathTraversalError(
                                message="Directory symlink escapes the project root.",
                                details=f"Path: {entry_path}",
                            )
                        raise ProjectDiscoveryError(
                            message="Directory symlink would create an unscanned subtree.",
                            details=f"Path: {entry_path}",
                        )
                    child_directories.append(entry_path)
                    continue

                filename = entry.name
                folded_name = filename.casefold()
                if folded_name.endswith(EXCLUDED_EXTENSIONS):
                    continue
                if normalized_extensions is not None and not folded_name.endswith(
                    normalized_extensions
                ):
                    continue

                candidate = entry_path
                real_candidate = os.path.realpath(candidate)
                if not is_path_within_root(real_candidate, real_root):
                    raise PathTraversalError(
                        message="Discovered file resolves outside the project root.",
                        details=f"Path: {candidate}",
                    )
                try:
                    file_stat = os.stat(real_candidate, follow_symlinks=False)
                except OSError as err:
                    raise ProjectDiscoveryError(
                        message="Discovered file could not be inspected.",
                        details=f"Path: {candidate} | {err}",
                    ) from err
                if not stat.S_ISREG(file_stat.st_mode):
                    raise InvalidFileTypeError(
                        message="Discovered path is not a regular file.",
                        details=f"Path: {candidate} | mode={oct(file_stat.st_mode)}",
                    )
                normalized_candidate = os.path.normpath(real_candidate)
                if normalized_candidate in discovered:
                    continue
                if len(discovered) >= max_files:
                    raise ProjectDiscoveryLimitError(
                        message="Project discovery file budget exceeded.",
                        details=f"Limit: {max_files}; next path: {candidate}",
                    )
                if discovered_bytes + file_stat.st_size > max_total_bytes:
                    raise ProjectDiscoveryLimitError(
                        message="Project discovery byte budget exceeded.",
                        details=(
                            f"Limit: {max_total_bytes}; next path: {candidate}; "
                            f"next size: {file_stat.st_size}."
                        ),
                    )
                discovered.add(normalized_candidate)
                discovered_bytes += file_stat.st_size
            pending_directories.extend(reversed(child_directories))
    except (
        PathTraversalError,
        ProjectDiscoveryError,
        InvalidFileTypeError,
    ):
        raise
    except OSError as err:
        raise ProjectDiscoveryError(
            message="Project traversal failed unexpectedly.",
            details=f"Path: {real_root} | {err}",
        ) from err

    return sorted(discovered, key=_path_sort_key)
