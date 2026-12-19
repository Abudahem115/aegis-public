"""Explicit reasons for resolved and unresolved call edges."""

from enum import StrEnum


class CallResolutionReason(StrEnum):
    """Explain every minimal-linker outcome without implicit guessing."""

    SAME_MODULE_DEFINITION = "same_module_definition"
    IMPORTED_DEFINITION = "imported_definition"
    IMPORTED_MODULE_DEFINITION = "imported_module_definition"
    DYNAMIC_TARGET = "dynamic_target"
    DEFERRED_SCOPE = "deferred_scope"
    UNKNOWN_BINDING = "unknown_binding"
    RELATIVE_IMPORT_BEYOND_ROOT = "relative_import_beyond_root"
    WILDCARD_IMPORT_UNSUPPORTED = "wildcard_import_unsupported"
    EXTERNAL_MODULE = "external_module"
    MISSING_PROJECT_DEFINITION = "missing_project_definition"
    UNSUPPORTED_TARGET_SHAPE = "unsupported_target_shape"
    AMBIGUOUS_BINDING = "ambiguous_binding"
    VALUE_BINDING_UNRESOLVED = "value_binding_unresolved"
    INVALID_SCOPE_DIRECTIVE = "invalid_scope_directive"
    DYNAMIC_NAMESPACE_UNRESOLVED = "dynamic_namespace_unresolved"
