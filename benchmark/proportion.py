"""A reported proportion: never a bare float."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Proportion:
    """Carry numerator, denominator, and interval together.

    The protocol requires every proportion to be reported with its numerator,
    denominator, and 95% interval. Bundling them makes the undefined case
    explicit: `value` is None when the denominator is zero, so a report cannot
    print 0.0 for a metric that was never measured.
    """

    name: str
    numerator: int
    denominator: int
    value: float | None
    lower: float
    upper: float
    one_sided_upper: bool = False
