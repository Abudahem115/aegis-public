"""Atomically persist one complete reviewer CSV snapshot."""

import csv
import os
import tempfile
from pathlib import Path

from .constants import REVIEW_FIELDNAMES


def save_reviewer_sheet(path: Path, rows: tuple[dict[str, str], ...]) -> None:
    """Replace one reviewer sheet only after a complete temporary write."""

    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            writer = csv.DictWriter(handle, fieldnames=REVIEW_FIELDNAMES)
            writer.writeheader()
            writer.writerows(rows)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        temporary_path = None
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
