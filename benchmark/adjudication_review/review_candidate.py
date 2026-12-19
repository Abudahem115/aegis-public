"""One pending reviewer row and its persisted sheet context."""

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True, slots=True)
class ReviewCandidate:
    """Bind one row to its origin, index, and complete CSV snapshot."""

    origin: str
    sheet_path: Path
    row_index: int
    rows: tuple[dict[str, str], ...]
    row: dict[str, str]
