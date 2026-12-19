"""Explicit snapshot-to-module pairing for project verification."""

from dataclasses import dataclass

from ...parsers import ProjectModule
from ...validation import FileSnapshot


@dataclass(frozen=True, slots=True)
class InterproceduralModuleInput:
    """Bind immutable source bytes to the exact parsed project module."""

    snapshot: FileSnapshot
    module: ProjectModule
