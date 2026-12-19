"""Supported language-neutral Boolean predicate kinds."""

from enum import StrEnum


class PathPredicateKind(StrEnum):
    """Representation of one atom used by the bounded path formula."""

    BOOLEAN_SYMBOL = "boolean_symbol"
    BOOLEAN_CONSTANT = "boolean_constant"
    # A runtime condition this engine does not model, free in both directions
    # and carrying no definition evidence. `BOOLEAN_SYMBOL` deliberately cannot
    # express that: its identity *is* the set of definitions reaching the
    # condition, so two reads of the same value share a symbol and the solver
    # may reason about their agreement. An opaque condition makes no such
    # claim. It is keyed by its CFG node alone, so two occurrences of
    # `platform.system() == "Windows"` are two symbols -- equating them would
    # assert the call is pure, which nothing here has established.
    OPAQUE_CONDITION = "opaque_condition"
