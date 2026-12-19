"""Conservative uncertainty record for return taint propagation."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class InterproceduralReturnTaintUncertainty:
    """Uncertainty record during return-value taint analysis."""

    seed_id: str | None
    caller_module_id: str
    reason: str
