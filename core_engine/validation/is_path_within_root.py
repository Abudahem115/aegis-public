"""Check whether a resolved path remains inside a project root."""

import os

from ._coerce_path import _coerce_path
from .path_types import PathInput


def is_path_within_root(candidate_path: PathInput, root_dir: PathInput) -> bool:
    """Return whether a resolved path is contained by the resolved root."""
    candidate = os.path.realpath(_coerce_path(candidate_path, "candidate_path"))
    root = os.path.realpath(_coerce_path(root_dir, "root_dir"))
    try:
        common = os.path.commonpath((root, candidate))
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(root)
