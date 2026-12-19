"""Say plainly which questions a set of samples has no data to answer.

A stratum can hold many samples and still be unable to support a metric. The
v1 pilot's headline "0% intraprocedural detection" came from exactly that: a
real denominator over samples that were all outside the modeled scope. So
estimability is computed and reported beside every result, and a metric with
no denominator is undefined rather than zero.
"""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Estimability:
    """What a stratum's composition allows it to measure."""

    in_scope_count: int
    vulnerable_count: int
    safe_count: int
    detection_estimable: bool
    false_positive_estimable: bool
    warnings: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        """Return the reported shape."""

        return {
            "detection_estimable": self.detection_estimable,
            "false_positive_estimable": self.false_positive_estimable,
            "warnings": list(self.warnings),
        }


def estimability(vulnerable: int, safe: int) -> Estimability:
    """Return what a stratum with this composition can and cannot estimate."""

    warnings: list[str] = []
    if vulnerable + safe == 0:
        warnings.append(
            "no in-scope sample: this stratum measures nothing about "
            "detection. Any zero here is an absence of measurement, not a "
            "measured absence."
        )
    else:
        if vulnerable == 0:
            warnings.append(
                "no vulnerable sample: recall and false assurance are "
                "undefined here, not zero."
            )
            if safe == 0:
                warnings.append("no safe sample: specificity is undefined here.")
        elif safe == 0:
            warnings.append(
                "no safe sample: precision cannot be distinguished from 1.0 "
                "by this stratum alone."
            )
    return Estimability(
        in_scope_count=vulnerable + safe,
        vulnerable_count=vulnerable,
        safe_count=safe,
        detection_estimable=vulnerable > 0,
        false_positive_estimable=safe > 0,
        warnings=tuple(warnings),
    )
