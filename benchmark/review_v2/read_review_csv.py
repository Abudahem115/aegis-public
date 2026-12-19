"""Read an Excel CSV UTF-8 export with exact headers and bounded cells."""

import csv
import hashlib
import io
from pathlib import Path

from .constants import CSV_FIELDS, MAX_CELL_CHARS
from .read_bounded_bytes import read_bounded_bytes


def read_review_csv(path: Path) -> tuple[list[dict[str, str]], str]:
    raw = read_bounded_bytes(path)
    text = raw.decode("utf-8-sig")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    header = next(reader, None)
    if header != list(CSV_FIELDS):
        raise ValueError(
            "review CSV headers/order do not match v2; export only the Review sheet as comma-separated CSV UTF-8"
        )
    rows: list[dict[str, str]] = []
    for values in reader:
        if len(values) != len(CSV_FIELDS) or any(
            len(value) > MAX_CELL_CHARS or "\x00" in value for value in values
        ):
            raise ValueError("malformed review row or oversized field")
        rows.append(dict(zip(CSV_FIELDS, values, strict=True)))
        if len(rows) > 162:
            raise ValueError("more review rows than the fixed 162-sample packet")
    return rows, hashlib.sha256(raw).hexdigest()
