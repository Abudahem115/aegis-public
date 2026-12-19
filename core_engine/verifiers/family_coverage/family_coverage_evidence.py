"""One exact sink evaluation accepted by family coverage accounting."""

from dataclasses import dataclass

from ...parsers import SourceSpan


@dataclass(frozen=True, slots=True)
class FamilyCoverageEvidence:
    """Identify a call whose candidate violation constraint was conclusively solved."""

    cwe_id: str
    module_id: str
    span: SourceSpan
    target_path: tuple[str, ...]
