"""Render one (base, variant) pair, or refuse an invalid combination."""

from .bind_sink import bind_sink
from .constants import ENTRY, RELAY_FN, SINK_FN
from .indent_body import indent_body
from .invalid_combination import InvalidCombination
from .prepare_variant import prepare_variant
from .sink_is_inside_a_function import sink_is_inside_a_function
from .surface_variants import Variant
from .vulnerability_bases import Base

__all__ = [
    "ENTRY",
    "RELAY_FN",
    "SINK_FN",
    "InvalidCombination",
    "render_sample",
    "sink_is_inside_a_function",
]


def render_sample(base: Base, variant: Variant) -> str:
    """Return runnable source for this base rendered in this surface form."""

    variant = prepare_variant(base, variant)
    imports, sink_expression = bind_sink(base, variant)
    sink_line = sink_expression.replace("{v}", variant.sink_arg or "v")
    header = f"{imports}\n\n\n" if imports else ""
    body = variant.body

    if variant.wrap == "module":
        prefix = f"{body}\n" if body else ""
        return f"{header}{prefix}{sink_line}\n"
    if variant.wrap == "call_site":
        return f"{header}{sink_line}\n"
    if variant.wrap == "same_function":
        return f"{header}def {ENTRY}():\n{indent_body(body)}    {sink_line}\n\n\n{ENTRY}()\n"
    if variant.wrap == "one_hop":
        return f"{header}def {SINK_FN}(v):\n    {sink_line}\n\n\n{body}\n{SINK_FN}(v)\n"
    if variant.wrap == "two_hops":
        return (
            f"{header}def {SINK_FN}(v):\n    {sink_line}\n\n\n"
            f"def {RELAY_FN}(v):\n    {SINK_FN}(v)\n\n\n"
            f"{body}\n{RELAY_FN}(v)\n"
        )
    if variant.wrap == "in_fn_one_hop":
        return (
            f"{header}def {SINK_FN}(v):\n    {sink_line}\n\n\n"
            f"def {ENTRY}():\n{indent_body(body)}    {SINK_FN}(v)\n\n\n{ENTRY}()\n"
        )
    raise InvalidCombination(f"unknown wrap {variant.wrap!r}")
