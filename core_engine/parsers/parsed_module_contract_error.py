"""Check the language-neutral ParsedModule trust-boundary contract."""

import re

from .foundation import LanguageId, SourceSpan
from .ir import (
    AnonymousScope,
    AnonymousScopeKind,
    CallExecutionKind,
    CallReference,
    Definition,
    ImportReference,
    ParsedModule,
    ScopeOwnership,
    ScopeOwnershipKind,
    SymbolBinding,
    SymbolBindingKind,
    SymbolKind,
    TopLevelSymbol,
)
from .scope_owner_span import scope_owner_span
from .source_span_is_within import source_span_is_within


def parsed_module_contract_error(
    parsed_module: object,
    expected_language_id: LanguageId,
    *,
    expected_path: str | None = None,
    expected_sha256: str | None = None,
    expected_size_bytes: int | None = None,
) -> str | None:
    """Return the first contract violation, or None for valid common IR."""

    if not isinstance(parsed_module, ParsedModule):
        return f"Expected ParsedModule, got {type(parsed_module).__name__}."
    if parsed_module.language_id is not expected_language_id:
        return "ParsedModule language identity does not match the selected plugin."
    if expected_path is not None and parsed_module.path != expected_path:
        return "ParsedModule path does not match the immutable source snapshot."
    if expected_sha256 is not None and parsed_module.source_sha256 != expected_sha256:
        return "ParsedModule SHA-256 does not match the immutable source snapshot."
    text_fields = (
        parsed_module.path,
        parsed_module.encoding,
        parsed_module.ir_schema_version,
        parsed_module.parser_name,
        parsed_module.parser_version,
        parsed_module.grammar_name,
        parsed_module.grammar_version,
    )
    if any(
        not isinstance(value, str) or not value or "\x00" in value
        for value in text_fields
    ):
        return "ParsedModule provenance text must be non-empty and NUL-free."
    if re.fullmatch(r"[0-9a-f]{64}", parsed_module.source_sha256) is None:
        return "ParsedModule source_sha256 must be a lowercase SHA-256 digest."
    if (
        isinstance(parsed_module.grammar_abi_version, bool)
        or not isinstance(parsed_module.grammar_abi_version, int)
        or parsed_module.grammar_abi_version < 0
    ):
        return "ParsedModule grammar ABI version must be a non-negative integer."

    module_span = parsed_module.span
    if not isinstance(module_span, SourceSpan) or not source_span_is_within(
        module_span,
        module_span,
    ):
        return "ParsedModule root source span is malformed."
    if (
        module_span.start_byte != 0
        or module_span.start_line != 0
        or module_span.start_column != 0
    ):
        return "ParsedModule root source span must start at byte and point zero."
    if expected_size_bytes is not None and module_span.end_byte != expected_size_bytes:
        return "ParsedModule root byte span does not cover the complete snapshot."

    collections = (
        (parsed_module.anonymous_scopes, AnonymousScope, "anonymous_scopes"),
        (parsed_module.bindings, SymbolBinding, "bindings"),
        (parsed_module.calls, CallReference, "calls"),
        (parsed_module.definitions, Definition, "definitions"),
        (parsed_module.imports, ImportReference, "imports"),
        (parsed_module.top_level_symbols, TopLevelSymbol, "top_level_symbols"),
    )
    for values, expected_type, field_name in collections:
        if not isinstance(values, tuple) or any(
            not isinstance(value, expected_type) for value in values
        ):
            return f"ParsedModule {field_name} must be a tuple of {expected_type.__name__}."
        if any(not source_span_is_within(value.span, module_span) for value in values):
            return f"ParsedModule {field_name} contains an invalid source span."
        positions = tuple(
            (value.span.start_byte, value.span.end_byte) for value in values
        )
        if positions != tuple(sorted(positions)):
            return f"ParsedModule {field_name} must be in deterministic source order."

    definition_ids = tuple(
        definition.definition_id for definition in parsed_module.definitions
    )
    anonymous_scope_ids = tuple(
        scope.scope_id for scope in parsed_module.anonymous_scopes
    )
    if len(definition_ids) != len(set(definition_ids)):
        return "ParsedModule definition IDs must be unique within the file."
    if len(anonymous_scope_ids) != len(set(anonymous_scope_ids)):
        return "ParsedModule anonymous scope IDs must be unique within the file."
    definitions_by_id = {
        definition.definition_id: definition for definition in parsed_module.definitions
    }
    anonymous_scopes_by_id = {
        scope.scope_id: scope for scope in parsed_module.anonymous_scopes
    }
    definition_spans = {
        definition_id: definition.span
        for definition_id, definition in definitions_by_id.items()
    }
    anonymous_scope_spans = {
        scope_id: scope.span for scope_id, scope in anonymous_scopes_by_id.items()
    }

    for definition in parsed_module.definitions:
        if (
            not isinstance(definition.definition_id, str)
            or not definition.definition_id
            or "\x00" in definition.definition_id
            or not isinstance(definition.name, str)
            or not definition.name
            or "\x00" in definition.name
            or not isinstance(definition.qualified_name, str)
            or not definition.qualified_name
            or "\x00" in definition.qualified_name
            or not isinstance(definition.kind, SymbolKind)
            or (
                definition.parent_definition_id is not None
                and (
                    not isinstance(definition.parent_definition_id, str)
                    or not definition.parent_definition_id
                )
            )
            or not source_span_is_within(definition.span, module_span)
            or not source_span_is_within(definition.name_span, definition.span)
        ):
            return "ParsedModule contains a malformed named definition."
        if definition.parent_definition_id is not None:
            parent_span = definition_spans.get(definition.parent_definition_id)
            if parent_span is None or not source_span_is_within(
                definition.span,
                parent_span,
            ):
                return "ParsedModule definition parent does not contain its child."
        current_id = definition.parent_definition_id
        seen_ids = {definition.definition_id}
        while current_id is not None:
            if current_id in seen_ids or current_id not in definition_spans:
                return "ParsedModule definition ownership graph is cyclic or dangling."
            seen_ids.add(current_id)
            current_id = definitions_by_id[current_id].parent_definition_id

    for anonymous in parsed_module.anonymous_scopes:
        if (
            not isinstance(anonymous.scope_id, str)
            or not anonymous.scope_id
            or "\x00" in anonymous.scope_id
            or not isinstance(anonymous.kind, AnonymousScopeKind)
            or not source_span_is_within(anonymous.span, module_span)
        ):
            return "ParsedModule contains a malformed anonymous scope."
        parent_span = scope_owner_span(
            anonymous.parent_scope,
            module_span,
            definition_spans,
            anonymous_scope_spans,
        )
        if parent_span is None or not source_span_is_within(
            anonymous.span, parent_span
        ):
            return (
                "ParsedModule anonymous scope has an invalid or non-containing parent."
            )
        current_scope = anonymous.parent_scope
        seen_scope_ids = {anonymous.scope_id}
        while (
            isinstance(current_scope, ScopeOwnership)
            and current_scope.kind is ScopeOwnershipKind.ANONYMOUS
        ):
            if (
                current_scope.scope_id is None
                or current_scope.scope_id in seen_scope_ids
                or current_scope.scope_id not in anonymous_scope_spans
            ):
                return "ParsedModule anonymous scope graph is cyclic or dangling."
            seen_scope_ids.add(current_scope.scope_id)
            current_scope = anonymous_scopes_by_id[current_scope.scope_id].parent_scope

    scoped_facts = parsed_module.imports + parsed_module.bindings + parsed_module.calls
    for fact in scoped_facts:
        owner_span = scope_owner_span(
            fact.scope,
            module_span,
            definition_spans,
            anonymous_scope_spans,
        )
        if owner_span is None or not source_span_is_within(fact.span, owner_span):
            return "ParsedModule fact has an invalid owner or escapes its owner span."

    for reference in parsed_module.imports:
        optional_names = (reference.imported_name, reference.local_name)
        if (
            not isinstance(reference.module_path, str)
            or not reference.module_path
            or "\x00" in reference.module_path
            or any(
                value is not None
                and (not isinstance(value, str) or not value or "\x00" in value)
                for value in optional_names
            )
        ):
            return "ParsedModule contains a malformed import reference."
    for binding in parsed_module.bindings:
        if (
            not isinstance(binding.name, str)
            or not binding.name
            or "\x00" in binding.name
            or not isinstance(binding.kind, SymbolBindingKind)
        ):
            return "ParsedModule contains a malformed symbol binding."
    for call in parsed_module.calls:
        if call.target_path is not None and (
            not isinstance(call.target_path, tuple)
            or not call.target_path
            or any(
                not isinstance(part, str) or not part or "\x00" in part
                for part in call.target_path
            )
        ):
            return "ParsedModule contains a malformed static call target."
        if not isinstance(
            call.execution_kind, CallExecutionKind
        ) or not source_span_is_within(call.target_span, call.span):
            return "ParsedModule contains malformed call semantics or target span."
    for symbol in parsed_module.top_level_symbols:
        if (
            not isinstance(symbol.name, str)
            or not symbol.name
            or "\x00" in symbol.name
            or not isinstance(symbol.kind, SymbolKind)
            or not source_span_is_within(symbol.span, module_span)
        ):
            return "ParsedModule contains a malformed top-level symbol."
    expected_top_level = tuple(
        (definition.name, definition.kind)
        for definition in parsed_module.definitions
        if definition.parent_definition_id is None
    )
    actual_top_level = tuple(
        (symbol.name, symbol.kind) for symbol in parsed_module.top_level_symbols
    )
    if actual_top_level != expected_top_level:
        return "ParsedModule top-level summary does not match named definition facts."
    return None
