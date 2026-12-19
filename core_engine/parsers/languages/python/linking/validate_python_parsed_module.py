"""Validate linker-critical invariants in normalized Python IR."""

import re

from .....exceptions import InvalidProjectModuleError
from ....ir import ScopeOwnershipKind
from ....linking import ProjectModule
from ..constants import (
    GRAMMAR_NAME,
    IR_SCHEMA_VERSION,
    PARSER_NAME,
    PYTHON_GRAMMAR_ABI_VERSION,
    PYTHON_GRAMMAR_PACKAGE_VERSION,
    SOURCE_ENCODING,
    TREE_SITTER_PACKAGE_VERSION,
)


def validate_python_parsed_module(project_module: ProjectModule) -> None:
    """Reject duplicate/cyclic definitions and inconsistent fact ownership."""

    parsed_module = project_module.parsed_module
    if (
        parsed_module.ir_schema_version != IR_SCHEMA_VERSION
        or parsed_module.encoding != SOURCE_ENCODING
        or parsed_module.parser_name != PARSER_NAME
        or parsed_module.parser_version != TREE_SITTER_PACKAGE_VERSION
        or parsed_module.grammar_name != GRAMMAR_NAME
        or parsed_module.grammar_version != PYTHON_GRAMMAR_PACKAGE_VERSION
        or parsed_module.grammar_abi_version != PYTHON_GRAMMAR_ABI_VERSION
        or re.fullmatch(r"[0-9a-f]{64}", parsed_module.source_sha256) is None
    ):
        raise InvalidProjectModuleError(
            "Python project module has incompatible parser provenance.",
            f"Module {project_module.module_id!r} cannot be linked safely.",
        )
    definition_ids = [
        definition.definition_id for definition in parsed_module.definitions
    ]
    if len(definition_ids) != len(set(definition_ids)):
        raise InvalidProjectModuleError(
            "Duplicate file-local definition ID.",
            f"Module {project_module.module_id!r} contains non-unique definitions.",
        )
    definitions_by_id = {
        definition.definition_id: definition for definition in parsed_module.definitions
    }
    anonymous_scope_ids = [
        anonymous.scope_id for anonymous in parsed_module.anonymous_scopes
    ]
    if len(anonymous_scope_ids) != len(set(anonymous_scope_ids)):
        raise InvalidProjectModuleError(
            "Duplicate anonymous scope ID.",
            f"Module {project_module.module_id!r} contains non-unique scopes.",
        )
    anonymous_scopes_by_id = {
        anonymous.scope_id: anonymous for anonymous in parsed_module.anonymous_scopes
    }
    for anonymous in parsed_module.anonymous_scopes:
        current_scope = anonymous.parent_scope
        seen_scope_ids = {anonymous.scope_id}
        while current_scope.kind is ScopeOwnershipKind.ANONYMOUS:
            if (
                current_scope.scope_id is None
                or current_scope.scope_id not in anonymous_scopes_by_id
                or current_scope.scope_id in seen_scope_ids
            ):
                raise InvalidProjectModuleError(
                    "Invalid anonymous scope ownership graph.",
                    f"Module {project_module.module_id!r}, scope {anonymous.scope_id!r}.",
                )
            seen_scope_ids.add(current_scope.scope_id)
            current_scope = anonymous_scopes_by_id[current_scope.scope_id].parent_scope
    for definition in parsed_module.definitions:
        current_id = definition.parent_definition_id
        seen = {definition.definition_id}
        while current_id is not None:
            if current_id not in definitions_by_id or current_id in seen:
                raise InvalidProjectModuleError(
                    "Invalid definition ownership graph.",
                    f"Module {project_module.module_id!r}, definition {definition.definition_id!r}.",
                )
            seen.add(current_id)
            current_id = definitions_by_id[current_id].parent_definition_id

    scopes = tuple(
        anonymous.parent_scope for anonymous in parsed_module.anonymous_scopes
    ) + tuple(
        fact.scope
        for fact in parsed_module.imports + parsed_module.bindings + parsed_module.calls
    )
    for scope in scopes:
        if scope.kind is ScopeOwnershipKind.MODULE and (
            scope.definition_id is not None or scope.scope_id is not None
        ):
            raise InvalidProjectModuleError(
                "Invalid module scope ownership.",
                f"Module {project_module.module_id!r} has an identified module scope.",
            )
        if scope.kind is ScopeOwnershipKind.DEFERRED and (
            scope.definition_id is not None or scope.scope_id is not None
        ):
            raise InvalidProjectModuleError(
                "Invalid deferred scope ownership.",
                f"Module {project_module.module_id!r} has an identified deferred scope.",
            )
        if scope.kind is ScopeOwnershipKind.DEFINITION and (
            scope.scope_id is not None
            or scope.definition_id is None
            or scope.definition_id not in definitions_by_id
        ):
            raise InvalidProjectModuleError(
                "Invalid definition scope ownership.",
                f"Module {project_module.module_id!r} references an unknown owner.",
            )
        if scope.kind is ScopeOwnershipKind.ANONYMOUS and (
            scope.definition_id is not None
            or scope.scope_id is None
            or scope.scope_id not in anonymous_scopes_by_id
        ):
            raise InvalidProjectModuleError(
                "Invalid anonymous scope ownership.",
                f"Module {project_module.module_id!r} references an unknown scope.",
            )

    module_span = parsed_module.span
    spans = (
        tuple(definition.span for definition in parsed_module.definitions)
        + tuple(anonymous.span for anonymous in parsed_module.anonymous_scopes)
        + tuple(
            fact.span
            for fact in parsed_module.imports
            + parsed_module.bindings
            + parsed_module.calls
        )
    )
    if any(
        span.start_byte < module_span.start_byte
        or span.end_byte > module_span.end_byte
        or span.start_byte > span.end_byte
        for span in spans
    ):
        raise InvalidProjectModuleError(
            "Python project module contains an out-of-bounds source span.",
            f"Module {project_module.module_id!r} cannot be linked safely.",
        )
    if any(
        call.target_span.start_byte < call.span.start_byte
        or call.target_span.end_byte > call.span.end_byte
        for call in parsed_module.calls
    ):
        raise InvalidProjectModuleError(
            "Python call target span escapes its call span.",
            f"Module {project_module.module_id!r} cannot be linked safely.",
        )
