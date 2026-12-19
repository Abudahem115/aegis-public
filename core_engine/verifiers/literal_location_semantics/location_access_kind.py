"""Literal location access kinds."""

from enum import StrEnum


class LocationAccessKind(StrEnum):
    """Direction of access for a literal location."""

    READ = "READ"
    WRITE = "WRITE"
