"""Conservative scope-ownership classifications."""

from enum import StrEnum


class ScopeOwnershipKind(StrEnum):
    """How confidently a parser fact is assigned to an execution scope."""

    MODULE = "module"
    DEFINITION = "definition"
    ANONYMOUS = "anonymous"
    DEFERRED = "deferred"
