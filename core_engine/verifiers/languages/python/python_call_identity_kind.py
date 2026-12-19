"""Conservative identity classes for verifier-side Python call accounting."""

from enum import StrEnum


class PythonCallIdentityKind(StrEnum):
    """Distinguish reviewed runtime namespaces from unresolved call boundaries."""

    BUILTIN = "builtin"
    STANDARD_LIBRARY = "standard_library"
    PROJECT = "project"
    EXTERNAL = "external"
    DYNAMIC = "dynamic"
    UNRESOLVED = "unresolved"
    # A path this parser resolved rather than read from a call: a proven
    # database cursor, a store into imported module state, a route
    # handler's return, a credential keyword, a string literal. There is
    # no callee behind any of them, so none is a call boundary and none
    # can be a coverage gap -- the engine proved the identity rather than
    # failing to.
    PARSER_RESOLVED = "parser_resolved"
