"""Language-neutral anonymous execution-scope categories."""

from enum import StrEnum


class AnonymousScopeKind(StrEnum):
    """Anonymous scopes that affect lexical binding and call ownership."""

    FUNCTION = "function"
    COMPREHENSION = "comprehension"
    TYPE_ALIAS = "type_alias"
