"""Immutable progress totals for human adjudication."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReviewProgress:
    """Count complete and incomplete review rows."""

    approved: int
    pending: int
    total: int
