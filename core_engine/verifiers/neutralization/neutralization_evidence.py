"""Immutable evidence for one recognized neutralization mechanism."""

from dataclasses import dataclass

from ...parsers import SourceSpan
from .neutralization_mechanism import NeutralizationMechanism


@dataclass(frozen=True, slots=True)
class NeutralizationEvidence:
    """Bind one mechanism call to the source spans it encloses."""

    mechanism: NeutralizationMechanism
    target_path: tuple[str, ...]
    span: SourceSpan
    protected_source_spans: tuple[SourceSpan, ...]
