"""Render a Proportion as the protocol reports it: never a bare float."""

from typing import Any

from .proportion import Proportion


def render_proportion(proportion: Proportion) -> dict[str, Any]:
    return {
        "numerator": proportion.numerator,
        "denominator": proportion.denominator,
        "value": proportion.value,
        "confidence_lower": proportion.lower,
        "confidence_upper": proportion.upper,
        "one_sided_upper": proportion.one_sided_upper,
    }
