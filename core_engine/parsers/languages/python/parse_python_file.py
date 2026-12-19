"""Python vertical-slice orchestration."""

from ....validation import FileSnapshot
from ...foundation import LanguageId, SourceSpan
from ...ir import ParsedModule
from .constants import (
    GRAMMAR_NAME,
    IR_SCHEMA_VERSION,
    PARSER_NAME,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    SOURCE_ENCODING,
    TREE_SITTER_PACKAGE_VERSION,
)
from .decode_utf8_source import decode_utf8_source
from .dynamic_namespace_bindings_from_imported_calls import (
    dynamic_namespace_bindings_from_imported_calls,
)
from .extract_python_anonymous_scopes import extract_python_anonymous_scopes
from .extract_python_bindings import extract_python_bindings
from .extract_python_calls import extract_python_calls
from .extract_python_definitions import extract_python_definitions
from .extract_python_imports import extract_python_imports
from .extract_top_level_symbols import extract_top_level_symbols
from .has_future_annotations import has_future_annotations
from .load_python_language import load_python_language
from .parse_valid_python_tree import parse_valid_python_tree
from .symbol_binding_source_order_key import symbol_binding_source_order_key
from .validate_python_runtime_version import validate_python_runtime_version
from .validate_python_semantics import validate_python_semantics
from .validate_python_source_complexity import validate_python_source_complexity


def parse_python_file(snapshot: FileSnapshot) -> ParsedModule:
    """Parse snapshot bytes without reopening their canonical path."""

    validate_python_runtime_version()
    decode_utf8_source(snapshot.content, snapshot.path)
    validate_python_source_complexity(snapshot.content, snapshot.path)
    language = load_python_language()
    tree = parse_valid_python_tree(snapshot.content, snapshot.path, language)
    root_end_byte = len(snapshot.content)
    root_end_row = snapshot.content.count(b"\n")
    last_newline = snapshot.content.rfind(b"\n")
    root_end_column = (
        root_end_byte if last_newline < 0 else root_end_byte - last_newline - 1
    )

    validate_python_semantics(snapshot.content, snapshot.path)

    # Complete whole-tree traversals before query normalizers walk parent
    # cursors. Tree-sitter Nodes carry native cursor state, so later code must
    # not traverse the complete tree after those parent walks.
    anonymous_scopes = extract_python_anonymous_scopes(
        tree.root_node,
        snapshot.content,
    )
    top_level_symbols = extract_top_level_symbols(
        tree.root_node,
        snapshot.content,
    )
    definitions = extract_python_definitions(
        tree.root_node,
        snapshot.content,
        language,
    )
    imports = extract_python_imports(tree.root_node, snapshot.content, language)
    calls = extract_python_calls(
        tree.root_node,
        snapshot.content,
        language,
        has_future_annotations(imports),
    )
    bindings = extract_python_bindings(tree.root_node, snapshot.content, language)
    bindings = tuple(
        sorted(
            bindings + dynamic_namespace_bindings_from_imported_calls(imports, calls),
            key=symbol_binding_source_order_key,
        )
    )
    return ParsedModule(
        path=snapshot.path,
        source_sha256=snapshot.sha256,
        language_id=LanguageId.PYTHON,
        encoding=SOURCE_ENCODING,
        ir_schema_version=IR_SCHEMA_VERSION,
        parser_name=PARSER_NAME,
        parser_version=TREE_SITTER_PACKAGE_VERSION,
        grammar_name=GRAMMAR_NAME,
        grammar_version=PYTHON_GRAMMAR_PACKAGE_VERSION,
        grammar_abi_version=language.abi_version,
        span=SourceSpan(
            start_byte=0,
            end_byte=root_end_byte,
            start_line=0,
            start_column=0,
            end_line=root_end_row,
            end_column=root_end_column,
        ),
        anonymous_scopes=anonymous_scopes,
        bindings=bindings,
        calls=calls,
        definitions=definitions,
        imports=imports,
        top_level_symbols=top_level_symbols,
    )
