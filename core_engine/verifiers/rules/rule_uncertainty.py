"""Immutable upstream uncertainty propagated into one rule result."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class RuleUncertainty:
    """Preserve the function and exact unsupported Taint fact."""

    function_definition_id: str
    syntax_kind: str
    span: SourceSpan
    reason: str
