"""Create deterministic file-local definition identifiers."""

from ...ir import SymbolKind


def make_definition_id(name: str, kind: SymbolKind, start_byte: int) -> str:
    """Build an opaque ID unique within one immutable source snapshot."""

    return f"{kind.value}:{start_byte}:{name}"
