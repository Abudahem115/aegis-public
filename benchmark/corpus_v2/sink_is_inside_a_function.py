"""Planned wrapper placement only; use target_call_facts for source evidence."""

from .constants import MODULE_SCOPE_WRAPS, VALID_WRAPS
from .invalid_combination import InvalidCombination
from .surface_variants import Variant


def sink_is_inside_a_function(variant: Variant) -> bool:
    if variant.wrap not in VALID_WRAPS:
        raise InvalidCombination(f"unknown wrap {variant.wrap!r}")
    return variant.wrap not in MODULE_SCOPE_WRAPS
