"""Immutable sink selection for one pre-solver taint rule."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class TaintRuleSink:
    """Select exact dangerous argument positions on one static sink path."""

    target_path: tuple[str, ...]
    argument_indices: tuple[int, ...]
