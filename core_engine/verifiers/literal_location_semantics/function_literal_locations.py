"""Immutable literal location collection for one function."""

from dataclasses import dataclass

from .literal_location_completeness import LiteralLocationCompleteness
from .literal_location_flow import LiteralLocationFlow
from .literal_location_uncertainty_reason import LiteralLocationUncertaintyReason
from .literal_value_location import LiteralValueLocation


@dataclass(frozen=True, slots=True)
class FunctionLiteralLocations:
    """Grouped literal locations, reaching flows, and completeness for one function."""

    definition_id: str
    locations: tuple[LiteralValueLocation, ...]
    flows: tuple[LiteralLocationFlow, ...]
    completeness: LiteralLocationCompleteness
    uncertainty_reasons: tuple[LiteralLocationUncertaintyReason, ...]
