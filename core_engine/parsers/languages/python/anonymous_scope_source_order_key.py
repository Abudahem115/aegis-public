"""Deterministic ordering key for anonymous scopes."""

from ...ir import AnonymousScope


def anonymous_scope_source_order_key(scope: AnonymousScope) -> tuple[int, int]:
    """Order anonymous scopes by their byte interval."""

    return (scope.span.start_byte, scope.span.end_byte)
