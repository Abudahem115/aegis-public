"""A copied Boolean guard over one source string or a Boolean constant."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class ProjectPrefixPredicate:
    frame_index: int
    module_id: str
    span: SourceSpan
    kind: str
    string_value: str
    constant_value: bool | None
    expected_value: bool
