"""One validated source plus its explicit import-root-relative path."""

from dataclasses import dataclass

from ...validation import FileSnapshot
from ..foundation import LanguageId


@dataclass(frozen=True, slots=True)
class ProjectSource:
    """Provide all caller-owned identity inputs without path guessing."""

    snapshot: FileSnapshot
    relative_path: str
    language_id: LanguageId
