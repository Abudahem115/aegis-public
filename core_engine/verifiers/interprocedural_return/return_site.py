"""Return site representing an explicit return statement in a callee function."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True)
class ReturnSite:
    """Explicit return statement site in a callee function."""

    site_id: str
    module_id: str
    definition_id: str
    source_sha256: str
    return_span: SourceSpan
    expression_span: SourceSpan | None
    is_try_finally_enclosed: bool
    is_generator: bool
