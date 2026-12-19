"""Deterministic source-order key for normalized call references."""

from ...ir import CallReference


def call_reference_source_order_key(call: CallReference) -> tuple[int, int, int]:
    """Sort calls by call range, then target end for deterministic nesting."""

    return call.span.start_byte, call.span.end_byte, call.target_span.end_byte
