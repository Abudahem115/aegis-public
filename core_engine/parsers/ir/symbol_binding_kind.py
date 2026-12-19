"""Small language-neutral symbol binding classifications."""

from enum import StrEnum


class SymbolBindingKind(StrEnum):
    """Facts needed to prevent unsafe static name resolution."""

    PARAMETER = "parameter"
    TYPE_PARAMETER = "type_parameter"
    WRITE = "write"
    GLOBAL_DIRECTIVE = "global_directive"
    NONLOCAL_DIRECTIVE = "nonlocal_directive"
    DYNAMIC_NAMESPACE = "dynamic_namespace"
