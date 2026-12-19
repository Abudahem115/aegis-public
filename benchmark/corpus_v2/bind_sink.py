"""Render the explicitly selected import spelling for a nominated target."""

from .invalid_combination import InvalidCombination
from .surface_variants import Variant
from .vulnerability_bases import Base


def bind_sink(base: Base, variant: Variant) -> tuple[str, str]:
    if variant.binding == "direct":
        return base.imports, base.sink_template
    if variant.binding not in {"alias", "fromimport"}:
        raise InvalidCombination(f"unknown binding {variant.binding!r}")
    if not base.imports or "\n" in base.imports:
        raise InvalidCombination(f"{base.base_id} has no single module binding to vary")
    module = base.imports.removeprefix("import ").strip()
    if variant.binding == "alias":
        alias = "".join(part[0] for part in module.split("_")) or "m"
        return f"import {module} as {alias}", base.sink_template.replace(
            f"{module}.", f"{alias}.", 1
        )
    attribute = base.sink_template.split("(", 1)[0].split(".")[-1]
    return f"from {module} import {attribute}", base.sink_template.replace(
        f"{module}.{attribute}", attribute, 1
    )
