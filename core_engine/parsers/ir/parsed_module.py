"""Normalized result of the first parser vertical slice."""

from dataclasses import dataclass

from ..foundation import LanguageId, SourceSpan
from .anonymous_scope import AnonymousScope
from .call_reference import CallReference
from .definition import Definition
from .import_reference import ImportReference
from .symbol_binding import SymbolBinding
from .top_level_symbol import TopLevelSymbol


@dataclass(frozen=True, slots=True)
class ParsedModule:
    """Serializable, immutable module IR with parser provenance."""

    path: str
    source_sha256: str
    language_id: LanguageId
    encoding: str
    ir_schema_version: str
    parser_name: str
    parser_version: str
    grammar_name: str
    grammar_version: str
    grammar_abi_version: int
    span: SourceSpan
    anonymous_scopes: tuple[AnonymousScope, ...]
    bindings: tuple[SymbolBinding, ...]
    calls: tuple[CallReference, ...]
    definitions: tuple[Definition, ...]
    imports: tuple[ImportReference, ...]
    top_level_symbols: tuple[TopLevelSymbol, ...]
