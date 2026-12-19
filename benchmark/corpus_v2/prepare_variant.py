"""Keep topology fixed within a base and compose Python as Python."""

from dataclasses import replace

from .constants import PYTHON_COMPOSITION_BODIES, SURFACE_DIMENSIONS, VALID_WRAPS
from .invalid_combination import InvalidCombination
from .surface_variants import Variant
from .vulnerability_bases import Base


def prepare_variant(base: Base, variant: Variant) -> Variant:
    """Return a concrete rendering choice, never a security/scope judgment."""

    if variant.wrap not in VALID_WRAPS:
        raise InvalidCombination(f"unknown wrap {variant.wrap!r}")
    if variant.binding not in {"direct", "alias", "fromimport"}:
        raise InvalidCombination(f"unknown binding {variant.binding!r}")
    if variant.dimension not in SURFACE_DIMENSIONS | {"placement"}:
        raise InvalidCombination(f"unknown dimension {variant.dimension!r}")
    if base.surface_topology not in {"function_local", "cross_function"}:
        raise InvalidCombination(f"unknown topology {base.surface_topology!r}")
    if base.composition_context not in {"shell_text", "python_expression"}:
        raise InvalidCombination(f"unknown composition {base.composition_context!r}")
    body, wrap = variant.body, variant.wrap
    if variant.dimension in SURFACE_DIMENSIONS:
        wrap = (
            "in_fn_one_hop"
            if base.surface_topology == "cross_function"
            else "same_function"
        )
    if (
        variant.dimension == "composition"
        and base.composition_context == "python_expression"
    ):
        if variant.variant_id not in PYTHON_COMPOSITION_BODIES:
            raise InvalidCombination(
                f"unknown Python composition {variant.variant_id!r}"
            )
        body = PYTHON_COMPOSITION_BODIES[variant.variant_id]
    return replace(variant, body=body, wrap=wrap)
