"""Canonical identity for one argument-to-parameter binding."""

import hashlib
import json

from .call_argument_binding import CallArgumentBinding


def call_argument_binding_id(binding: CallArgumentBinding) -> str:
    """Digest every binding field except the identity being derived."""

    payload = json.dumps(
        {
            "argument": [
                binding.argument_kind.value,
                binding.argument_position,
                binding.argument_name,
                binding.argument_span.start_byte,
                binding.argument_span.end_byte,
                binding.argument_value_id,
            ],
            "call": [
                binding.call_edge_id,
                binding.call_site_id,
                binding.call_span.start_byte,
                binding.call_span.end_byte,
            ],
            "callee": [
                binding.callee_module_id,
                binding.callee_definition_id,
                binding.callee_source_sha256,
            ],
            "caller": [
                binding.caller_module_id,
                binding.caller_definition_id,
                binding.caller_source_sha256,
            ],
            "parameter": [
                binding.parameter_id,
                binding.parameter_name,
                binding.parameter_kind.value,
                binding.parameter_position,
                binding.parameter_span.start_byte,
                binding.parameter_span.end_byte,
            ],
        },
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"argument-binding:{hashlib.sha256(payload).hexdigest()}"
