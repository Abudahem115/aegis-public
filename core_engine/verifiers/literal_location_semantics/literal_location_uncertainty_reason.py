"""Explicit typed reasons for literal location uncertainties."""

from enum import StrEnum


class LiteralLocationUncertaintyReason(StrEnum):
    """Typed reasons explaining unmodeled location features or limits."""

    DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED = "DYNAMIC_SUBSCRIPT_KEY_NOT_MODELED"
    ALIAS_RELATION_NOT_MODELED = "ALIAS_RELATION_NOT_MODELED"
    CHAINED_LOCATION_NOT_MODELED = "CHAINED_LOCATION_NOT_MODELED"
    INTERPROCEDURAL_OBJECT_EFFECTS_NOT_MODELED = (
        "INTERPROCEDURAL_OBJECT_EFFECTS_NOT_MODELED"
    )
    LITERAL_LOCATION_LIMIT_REACHED = "LITERAL_LOCATION_LIMIT_REACHED"
